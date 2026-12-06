/*
 * Safeguards, composed: the screen with its posture, switches, locked paths
 * and recovery tools; a recovery snapshot taken and branches restored from
 * one; the repository's activity and evidence exported; the security scan;
 * every file path of the branch, read once for the palette and the screen;
 * a folder moved or deleted from its menu; and the repository deleted. What
 * they ask of the rest of the page is handed in by `hooks`, and asked for
 * only when it is needed, by which time the rest is composed.
 */

import { state } from '../platform/page-state.ts';
import { createSnapshotRecovery } from '../features/safeguards/snapshot-recovery.ts';
import type { SnapshotRecovery } from '../features/safeguards/snapshot-recovery.ts';
import { createRepositoryExports } from '../features/safeguards/repository-exports.ts';
import type { RepositoryExports } from '../features/safeguards/repository-exports.ts';
import { createSecurityScan } from '../features/safeguards/security-scan.ts';
import type { SecurityScan } from '../features/safeguards/security-scan.ts';
import { createFileIndex } from '../features/workbench/file-index.ts';
import type { FileIndex } from '../features/workbench/file-index.ts';
import { createSafeguards } from '../features/safeguards/safeguards-screen.ts';
import type { Safeguards } from '../features/safeguards/safeguards-screen.ts';
import { createFolderFlows } from '../features/workbench/folder-flows.ts';
import type { FolderFlows } from '../features/workbench/folder-flows.ts';
import { createRepositoryDeletion } from '../features/repositories/repository-deletion.ts';
import type { RepositoryDeletion } from '../features/repositories/repository-deletion.ts';
import { forgetRepository } from '../features/repositories/recent-repositories.ts';
import ExportSafety from '../features/workbench/export-safety.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import { timeAgo } from '../platform/text.ts';
import type { Shell } from './shell.ts';
import type { Chrome } from './chrome.ts';
import type { Security } from './security.ts';
import { find } from './dom.ts';
import { rememberHead, visiting } from './work.ts';
import { PRODUCT_NAME } from './product.ts';

export interface SafeguardsHooks {
  /* The tool open, and another chosen. */
  readonly currentTab: () => string;
  readonly switchTab: (tab: string) => void;
  /* One of the reader's own repositories chosen for a tool, when the one open is not theirs. */
  readonly pickRepository: (target: string, options: { readonly own: boolean }) => unknown;
  /* The workspace's posture read again once something in it changed. */
  readonly invalidatePosture: () => void;
  /* The repository read again and its tree from the top, once a branch was restored. */
  readonly refreshRepository: () => void;
  readonly reloadTree: () => void;
  /* The repositories listed again from their first page. */
  readonly loadRepos: (reset: boolean) => unknown;
}

export interface PageSafeguards {
  readonly snapshotRecovery: SnapshotRecovery;
  readonly exports: RepositoryExports;
  readonly securityScan: SecurityScan;
  readonly fileIndex: FileIndex;
  readonly screen: Safeguards;
  readonly folderFlows: FolderFlows;
  readonly repositoryDeletion: RepositoryDeletion;
  /* Safeguards shown, for the repository open or one of the reader's own. */
  readonly open: () => void;
  readonly render: (options?: Parameters<Safeguards['render']>[0]) => unknown;
}

/* What a field of the page's one dialog holds as it closes; null when it has no such field. */
const fieldValue = (selector: string): string | null => find<HTMLInputElement>(selector)?.value ?? null;
const stored = (name: string): string | null => { try { return localStorage.getItem(name); } catch { return null; } };

export function composeSafeguards(shell: Shell, chrome: Chrome, security: Security, hooks: SafeguardsHooks): PageSafeguards {
  const { api } = shell.transport;
  const toast = (message: unknown, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };
  const modal = shell.modal;
  const { download, safety } = security;

  /*
   * A recovery snapshot taken, and branches restored from one
   * (features/safeguards/snapshot-recovery.ts): each for the repository it
   * was started on.
   */
  const snapshotRecovery = createSnapshotRecovery({
    api: (path, options) => api(path, options),
    work: () => state.work,
    stored,
    store: (name, value) => { try { localStorage.setItem(name, value); } catch { /* not kept: the snapshot still downloads */ } },
    modal: options => modal(options),
    value: fieldValue,
    toast,
    download: (name, text, type) => download(name, text, type),
    snapshotTaken: () => { hooks.invalidatePosture(); if (hooks.currentTab() === 'safeguards') void render(); },
    restored: () => { hooks.refreshRepository(); hooks.reloadTree(); }
  });
  /*
   * A repository's activity and its evidence package exported
   * (features/safeguards/repository-exports.ts): each for the repository it
   * was asked of, its files named for it.
   */
  const exports = createRepositoryExports({
    api: path => api(path),
    work: () => state.work,
    modal: options => modal(options),
    toast,
    present: error => { shell.presentError(error); },
    download: (name, text, type) => download(name, text, type),
    csv: activity => ExportSafety.activityCsv(activity),
    now: () => Date.now()
  });

  /*
   * The security scan (features/safeguards/security-scan.ts): a branch's
   * dependencies and the upload gate, reported on the branch it was asked of.
   */
  const securityScan = createSecurityScan({
    api: path => api(path),
    work: () => state.work,
    modal: options => modal(options),
    toast
  });
  /*
   * Every file path of the open branch, read once for the palette and
   * Safeguards (features/workbench/file-index.ts).
   */
  const fileIndex = createFileIndex({
    api: path => api(path),
    work: () => state.work,
    held: () => state.fileIndex,
    hold: files => { state.fileIndex = files; }
  });
  /*
   * Safeguards (features/safeguards/safeguards-screen.ts, safeguards-view.ts):
   * the posture, this app's switches beside the provider's rules, the locked
   * paths with their presets, and the recovery tools, drawn for the
   * repository open.
   */
  const screen = createSafeguards({
    root: () => find('#safeguardsRoot'),
    work: () => state.work,
    record: () => state.safety,
    safety,
    files: () => fileIndex.load(),
    api: path => api(path),
    toast,
    ago: iso => timeAgo(typeof iso === 'string' ? iso : null),
    stored,
    capabilities: root => { CapabilityUI.apply(root instanceof HTMLElement ? root : document); },
    flows: {
      snapshot: () => snapshotRecovery.snapshot(),
      recover: () => snapshotRecovery.recover(),
      scan: () => securityScan.scan(),
      activity: () => exports.activity(),
      evidence: () => exports.evidence()
    },
    activeElement: () => document.activeElement,
    focusFree: () => !document.activeElement || document.activeElement === document.body,
    escapeSelector: value => CSS.escape(value),
    now: () => Date.now()
  });
  /*
   * Safeguards is a section of the workbench, not a dialog over it: a reader
   * working through Audit and Exposure reaches it the same way, its address
   * is a place Back returns to, and changing a lock redraws it in place
   * rather than closing and reopening a window. Every entry point lands here.
   */
  function open(): void {
    if (!state.work || visiting()) { void hooks.pickRepository('safeguards', { own: true }); return; }
    if (chrome.pages.current() !== 'work') void chrome.showPage('work');
    hooks.switchTab('safeguards');
  }
  const render = (options?: Parameters<Safeguards['render']>[0]): unknown => screen.render(options);

  /*
   * A folder moved or deleted from its menu (features/workbench/folder-flows.ts),
   * and the repository deleted (features/repositories/repository-deletion.ts):
   * each for the repository and branch it was asked on.
   */
  const folderFlows = createFolderFlows({
    api: (path, options) => api(path, options),
    work: () => state.work,
    modal: options => modal(options),
    value: fieldValue,
    toast,
    remember: (work, branch, commit) => { if (state.work === work) rememberHead(commit, branch); },
    reloadTree: () => hooks.reloadTree(),
    productName: PRODUCT_NAME
  });
  const repositoryDeletion = createRepositoryDeletion({
    work: () => state.work,
    me: () => state.me,
    modal: options => modal(options),
    value: fieldValue,
    toast,
    stepUp: (action, scope, path, options, label) => shell.stepUp.send(action, scope, path, options, label),
    present: error => { shell.presentError(error); },
    forget: (owner, repo) => forgetRepository(() => localStorage, owner, repo),
    showRepositories: () => { void chrome.showPage('repos'); },
    loadRepositories: () => { void hooks.loadRepos(true); }
  });

  return Object.freeze({ snapshotRecovery, exports, securityScan, fileIndex, screen, folderFlows, repositoryDeletion, open, render });
}
