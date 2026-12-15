/*
 * What the open repository is working on, composed: the commits of the
 * branch, a page at a time, each one's diff under it; the pull requests,
 * each opening under its row with the audit's gate on it; the issues; the
 * releases; and two branches compared, with a pull request opened from
 * their difference. What it asks of the rest of the page -- the section
 * chosen, a commit's own time-machine actions -- is handed in by `hooks`,
 * and asked for only when it is needed, by which time the rest is composed.
 */

import { renderDiffFiles } from '../components/diff-view.ts';
import { EMPTY_ICON, META_ICON } from '../components/icons.ts';
import { renderMarkdownInto } from '../components/markdown.ts';
import { createReveal } from '../components/reveal.ts';
import { selectSegment as markSegment } from '../components/segments.ts';
import { capabilityWithdrawn, state } from '../platform/page-state.ts';
import { timeAgo } from '../platform/text.ts';
import { createCommitList } from '../features/workbench/commit-list.ts';
import type { CommitList } from '../features/workbench/commit-list.ts';
import { createPullList, isPendingPull } from '../features/workbench/pull-list.ts';
import type { PullList } from '../features/workbench/pull-list.ts';
import { createPullGate, renderPullGate } from '../features/workbench/pull-gate.ts';
import type { PullGate } from '../features/workbench/pull-gate.ts';
import { createPullDetail } from '../features/workbench/pull-detail.ts';
import type { PullDetail } from '../features/workbench/pull-detail.ts';
import { createIssueList } from '../features/workbench/issue-list.ts';
import type { IssueList } from '../features/workbench/issue-list.ts';
import { createIssueDetail } from '../features/workbench/issue-detail.ts';
import type { IssueDetail } from '../features/workbench/issue-detail.ts';
import { createReleaseList } from '../features/workbench/release-list.ts';
import type { ReleaseList } from '../features/workbench/release-list.ts';
import { createComparison } from '../features/workbench/compare-view.ts';
import type { Comparison } from '../features/workbench/compare-view.ts';
import { branchProtected as isProtectedBranch } from '../features/repositories/repository-branches.ts';
import { auditMoment } from '../features/uranus/audit-triage-controller.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import type { Shell } from './shell.ts';
import type { Repository } from './repository.ts';
import type { Security } from './security.ts';
import { find, need, record } from './dom.ts';
import { rememberHead, workPath } from './work.ts';

export interface CollaborationHooks {
  /* A section of the workbench chosen. */
  readonly switchTab: (tab: string) => void;
  /* A commit's own time-machine action: a revert, a restore, a hard reset. */
  readonly historyAction: (action: string, sha: string, message: unknown) => unknown;
}

export interface Collaboration {
  readonly commits: CommitList;
  readonly pulls: PullList;
  readonly gate: PullGate;
  readonly pullDetail: PullDetail;
  readonly issues: IssueList;
  readonly issueDetail: IssueDetail;
  readonly releases: ReleaseList;
  readonly comparison: Comparison;
  /* A detail opened under its row brought into view, its head where the reader can see it. */
  readonly reveal: (box: HTMLElement) => void;
  /* The changed files of a commit, a pull request or a comparison, drawn into `host`. */
  readonly diffFiles: (host: HTMLElement, files: unknown) => void;
}

const text = (value: unknown): string => (typeof value === 'string' ? value : '');

/* The repository and branch open, as a list is read for them; null with none open. */
function place(): { readonly owner: string; readonly repo: string; readonly branch: string } | null {
  const work = record(state.work);
  return work && work.repo ? { owner: text(work.owner), repo: text(work.repo), branch: text(work.branch) } : null;
}

export function composeCollaboration(shell: Shell, repository: Repository, security: Security, hooks: CollaborationHooks): Collaboration {
  const { api, apiCached } = shell.transport;
  const toast = (message: unknown, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };
  const applyCapabilities = (root: unknown): void => { CapabilityUI.apply(root instanceof HTMLElement ? root : document); };
  const diffFiles = (host: HTMLElement, files: unknown): void => renderDiffFiles(document, host, files);
  /* A field of the dialog open, by its id: what a detail's forms read. */
  const dialogField = (id: string): HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | null => {
    const element = document.getElementById(id);
    return element instanceof HTMLInputElement || element instanceof HTMLTextAreaElement || element instanceof HTMLSelectElement ? element : null;
  };
  /* A state chosen in a list's segmented control: shown as chosen, kept, and the list read in it. */
  const stateChooser = (selector: string, chosen: (value: string) => void): void => {
    need(selector).addEventListener('click', event => {
      const choice = event.target instanceof Element ? event.target.closest<HTMLElement>('.seg-btn') : null;
      if (!choice) return;
      markSegment(find(selector), button => button === choice);
      chosen(choice.dataset.v ?? '');
    });
  };

  /*
   * The commits of the branch open, a page at a time, each one's diff under
   * it with the time machine's actions (features/workbench/commit-list.ts),
   * and the changed files of a commit, a pull request or a comparison
   * (components/diff-view.ts).
   */
  const commits = createCommitList({
    document,
    host: () => need('#commitList'),
    more: () => need<HTMLButtonElement>('#moreCommitsBtn'),
    place: () => place(),
    commits: (at, page) => api(`/api/repo/${at.owner}/${at.repo}/commits?ref=${encodeURIComponent(at.branch)}&page=${page}`),
    commit: (at, sha) => api(`/api/repo/${at.owner}/${at.repo}/commit/${sha}`),
    ago: date => timeAgo(typeof date === 'string' ? date : null),
    selected: () => String(window.getSelection()),
    toast: (message, kind) => toast(message, kind),
    travel: {
      /* Reverting, restoring and resetting all write to the repository: offered only where the deployment serves that (C2). */
      offered: () => { const caps = record(state.caps); return (!caps || Boolean(caps.tm)) && !capabilityWithdrawn('restore'); },
      guarded: () => isProtectedBranch(state.work, record(state.work)?.branch),
      run: (action, sha, message) => hooks.historyAction(action, sha, message)
    }
  });
  need('#moreCommitsBtn').addEventListener('click', () => { void commits.more(); });

  /* The pull requests' state chosen: open, closed or all. */
  stateChooser('#prState', value => { state.prState = value; void pulls.load(); });
  /*
   * A detail opened under its row brought into view, its head where the
   * reader can see it once the scrolling stops (components/reveal.ts).
   */
  const reveal = createReveal({
    frame: run => requestAnimationFrame(run),
    cancelFrame: handle => cancelAnimationFrame(handle),
    later: (run, ms) => setTimeout(run, ms),
    cancelLater: handle => clearTimeout(handle),
    listen: (type, handler) => {
      window.addEventListener(type, handler, { capture: true, passive: true });
      return () => window.removeEventListener(type, handler, { capture: true });
    },
    smooth: () => state.settings.motion !== false,
    viewportHeight: () => window.innerHeight,
    scrolls: element => /^(auto|scroll)$/.test(getComputedStyle(element).overflowY)
  });
  /*
   * The pull requests of the repository open, in the state chosen, each
   * row's head a button opening its detail under it
   * (features/workbench/pull-list.ts).
   */
  const pulls = createPullList({
    document,
    host: () => need('#prList'),
    box: () => need('#prDetail'),
    place: () => { const at = place(); return at ? { owner: at.owner, repo: at.repo, state: state.prState } : null; },
    pulls: at => apiCached(`/api/repo/${at.owner}/${at.repo}/pulls?state=${at.state}`),
    pull: (at, number) => api(`/api/repo/${at.owner}/${at.repo}/pulls/${number}`),
    draw: (box, pull, number) => pullDetail.draw(box, pull, number),
    reveal: box => reveal(box),
    pending: () => (isPendingPull(state.pendingPull) ? state.pendingPull : null),
    forget: () => { state.pendingPull = null; },
    emptyIcon: EMPTY_ICON.pulls,
    ago: date => timeAgo(typeof date === 'string' ? date : null),
    toast: (message, kind) => toast(message, kind)
  });
  /*
   * The audit gate on a pull request: what your latest audit of its head
   * says about merging it, after the team's decisions, and what the
   * repository's active policies will do with that when Merge is pressed.
   * The same facts travel inside the merge itself, where the policy is
   * applied; this only shows them first, so a refusal is never the first the
   * reader hears of it.
   */
  const gate = createPullGate({
    offered: () => CapabilityUI.decision('code-audit').status === 'Supported',
    where: () => workPath(),
    read: (where, number) => api(`/api/repo/${where}/code-audit/gate?pull=${encodeURIComponent(String(number))}`),
    draw: (host, pull, answer) => renderPullGate(document, host, pull, answer, {
      ago: date => timeAgo(typeof date === 'string' ? date : null),
      moment: date => auditMoment(date),
      branchKnown: name => Array.from(need<HTMLSelectElement>('#branchSelect').options).some(option => option.value === name),
      audit: head => {
        const select = need<HTMLSelectElement>('#branchSelect');
        select.value = String(head);
        select.dispatchEvent(new Event('change'));
        hooks.switchTab('audit');
        void security.audit.run();
      }
    })
  });
  /* A pull request's detail as the list opens it, its actions, and a pull request opened (features/workbench/pull-detail.ts). */
  const pullDetail = createPullDetail({
    document,
    where: () => workPath(),
    scope: () => { const work = record(state.work); return { owner: work?.owner, repo: work?.repo }; },
    branch: () => record(state.work)?.branch,
    branches: () => {
      const work = record(state.work);
      const names = Array.isArray(work?.branches) ? work.branches.map(branch => record(branch)?.name) : [];
      return { names, head: work?.branch, base: work?.default_branch };
    },
    api: (path, options) => api(path, options),
    stepUp: (action, scope, path, options, label) => shell.stepUp.send(action, scope, path, options, label),
    confirm: request => shell.modal(request),
    field: id => dialogField(id),
    toast: (message, kind) => toast(message, kind),
    markdown: (element, source) => renderMarkdownInto(element, source),
    files: (host, files) => diffFiles(host, files),
    gate: (pull, box) => { void gate.paint(pull, box); },
    close: () => pulls.close(),
    reload: () => { void pulls.load(); },
    merged: (sha, branch) => rememberHead(sha, branch),
    refresh: () => repository.header.refresh(),
    ago: date => timeAgo(typeof date === 'string' ? date : null),
    closeIcon: META_ICON.close,
    applyCapabilities: root => applyCapabilities(root)
  });
  need('#newPrBtn').addEventListener('click', () => { void pullDetail.create(); });

  /* The issues' state chosen: open, closed or all. */
  stateChooser('#issueState', value => { state.issueState = value; void issues.load(); });
  /*
   * The issues of the repository open, in the state chosen, each row's head
   * a button opening its detail under it (features/workbench/issue-list.ts).
   */
  const issues = createIssueList({
    document,
    host: () => need('#issueList'),
    box: () => need('#issueDetail'),
    place: () => { const work = record(state.work); return work ? { owner: text(work.owner), repo: text(work.repo), state: state.issueState } : null; },
    issues: at => apiCached(`/api/repo/${at.owner}/${at.repo}/issues?state=${at.state}`),
    issue: (at, number) => api(`/api/repo/${at.owner}/${at.repo}/issues/${number}`),
    draw: (box, issue, number) => issueDetail.draw(box, issue, number),
    reveal: box => reveal(box),
    emptyIcon: EMPTY_ICON.issues,
    commentsIcon: META_ICON.comments,
    ago: date => timeAgo(typeof date === 'string' ? date : null),
    toast: (message, kind) => toast(message, kind)
  });
  /* An issue's detail as the list opens it, its actions, and an issue opened (features/workbench/issue-detail.ts). */
  const issueDetail = createIssueDetail({
    document,
    where: () => workPath(),
    api: (path, options) => api(path, options),
    confirm: request => shell.modal(request),
    field: id => dialogField(id),
    toast: (message, kind) => toast(message, kind),
    markdown: (element, source) => renderMarkdownInto(element, source),
    ago: date => timeAgo(typeof date === 'string' ? date : null),
    close: () => issues.close(),
    again: number => issues.again(number),
    reload: () => { void issues.load(); },
    closeIcon: META_ICON.close,
    applyCapabilities: root => applyCapabilities(root)
  });
  need('#newIssueBtn').addEventListener('click', () => { void issueDetail.create(); });

  /* The releases of the repository open, and a release published (features/workbench/release-list.ts). */
  const releases = createReleaseList({
    document,
    host: () => need('#releaseList'),
    place: () => { const work = record(state.work); return work ? { owner: text(work.owner), repo: text(work.repo) } : null; },
    releases: at => apiCached(`/api/repo/${at.owner}/${at.repo}/releases`),
    branch: () => record(state.work)?.branch,
    api: (path, options) => api(path, options),
    confirm: request => shell.modal(request),
    field: id => dialogField(id),
    markdown: (element, source) => renderMarkdownInto(element, source),
    ago: date => timeAgo(typeof date === 'string' ? date : null),
    emptyIcon: EMPTY_ICON.releases,
    toast: (message, kind) => toast(message, kind)
  });
  need('#newReleaseBtn').addEventListener('click', () => { void releases.create(); });

  /* Two branches compared, and a pull request opened from their difference (features/workbench/compare-view.ts). */
  const comparison = createComparison({
    host: () => need('#cmpResult'),
    where: () => (place() ? workPath() : null),
    sides: () => ({ base: need<HTMLSelectElement>('#cmpBase').value, head: need<HTMLSelectElement>('#cmpHead').value }),
    compare: (where, sides) => api(`/api/repo/${where}/compare?base=${encodeURIComponent(sides.base)}&head=${encodeURIComponent(sides.head)}`),
    files: (host, files) => diffFiles(host, files),
    applyCapabilities: host => applyCapabilities(host),
    openPull: sides => {
      hooks.switchTab('pulls');
      void pullDetail.create({ head: sides.head, base: sides.base });
    }
  });
  need('#cmpGo').addEventListener('click', () => { void comparison.run(); });

  return Object.freeze({ commits, pulls, gate, pullDetail, issues, issueDetail, releases, comparison, reveal, diffFiles });
}
