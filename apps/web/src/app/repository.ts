/*
 * The repository open in the workbench, composed: opened, named and let go
 * of; another chosen when a tool asks for one; its header's controls -- the
 * branch, its shield, a new branch, the star and the archive; the files card
 * stepping aside on a desk; the file tree and an entry's menu; and the
 * provider's rate. What it asks of the rest of the page -- the tool open,
 * each tool's views cleared and read again, a file opened or closed, the
 * workbench's lists emptied -- is handed in by `hooks`, and asked for only
 * when it is needed, by which time the rest is composed.
 */

import { pageStore, state } from '../platform/page-state.ts';
import { createWorkspace } from '../features/workbench/workspace.ts';
import type { Workspace, WorkspaceDeps } from '../features/workbench/workspace.ts';
import { createRepositoryOpener } from '../features/repositories/repository-opener.ts';
import type { RepositoryOpener } from '../features/repositories/repository-opener.ts';
import { createRepositoryPicker } from '../features/repositories/repository-picker-controller.ts';
import type { RepositoryPicker } from '../features/repositories/repository-picker-controller.ts';
import { createRepositoryHeader } from '../features/repositories/repository-header-controller.ts';
import type { RepositoryHeader } from '../features/repositories/repository-header-controller.ts';
import { fillBranchSelect } from '../features/repositories/repository-branches.ts';
import { nameRepository } from '../features/repositories/repository-header.ts';
import { recentRepositories } from '../features/repositories/recent-repositories.ts';
import { repositoryReference, sessionHost } from '../features/repositories/repository-reference.ts';
import RepoSigil from '../features/repositories/repo-sigil.ts';
import { createFilesPanel } from '../features/workbench/files-panel.ts';
import type { FilesPanel } from '../features/workbench/files-panel.ts';
import { createItemMenu } from '../features/workbench/item-menu.ts';
import { createFileTree } from '../features/workbench/file-tree.ts';
import type { FileTree } from '../features/workbench/file-tree.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import TrustUI from '../features/trust/TrustViews.tsx';
import { formatSize, timeAgo } from '../platform/text.ts';
import type { Shell } from './shell.ts';
import type { Chrome } from './chrome.ts';
import { editor, find, findAll, need, record } from './dom.ts';
import { guardedWrite, rememberHead, visiting } from './work.ts';

export interface RepositoryHooks {
  /* A start still learning who is signed in, waited for before a repository opens. */
  readonly arriving: () => Promise<unknown> | null;
  /* The tool open, and another chosen. */
  readonly currentTab: () => string;
  readonly switchTab: (tab: string) => void;
  /* Every view that belongs to one repository, each cleared on its own. */
  readonly views: readonly (() => void)[];
  /* The commits: back to their first page, and read. */
  readonly commits: WorkspaceDeps['commits'];
  /* Each tool's reading, asked again by Refresh; each tool that belongs to a branch, drawn again for another. */
  readonly reread: WorkspaceDeps['reread'];
  readonly redraw: WorkspaceDeps['redraw'];
  /* A file opened in the editor, and the one open closed. */
  readonly openFile: (path: string) => unknown;
  readonly closeFile: () => void;
  /* The workbench emptied for another repository: the file, the staged changes, the lists, the queue and the batch. */
  readonly emptyWorkbench: () => void;
  /* What an account leaving lets go of with the repository: the batch and the graph. */
  readonly forgetWork: () => void;
  /* The address written for what is open. */
  readonly saveRoute: () => void;
  /* The phone's file drawer closed. */
  readonly closeDrawer: () => void;
  /* The locked paths: whether a path is one, and a folder moved, deleted, or a path's lock changed. */
  readonly isProtected: (path: unknown) => boolean;
  readonly moveFolder: (path: unknown) => unknown;
  readonly deleteFolder: (path: unknown) => unknown;
  readonly toggleProtect: (path: unknown) => unknown;
}

/* Where a folder's rows are drawn: the tree itself, or an open folder's place in it. */
type TreeHost = Parameters<FileTree['load']>[1];

export interface Repository {
  readonly workspace: Workspace;
  readonly opener: RepositoryOpener;
  readonly picker: RepositoryPicker;
  readonly header: RepositoryHeader;
  readonly filesPanel: FilesPanel;
  readonly fileTree: FileTree;
  /* A repository opened: true once it is, false when it could not be, null when another opening replaced this one. */
  readonly open: (owner: string, repo: string) => Promise<boolean | null>;
  /* An account is leaving: a repository still opening for it never finishes, and its work goes. */
  readonly forget: () => void;
  readonly loadTree: (dirPath: string, host: TreeHost, isRoot: boolean) => Promise<void>;
  readonly refreshRate: () => Promise<void>;
}

/* The device's small answer to a press, where it has one. */
function haptic(ms = 8): void {
  try { if (navigator.vibrate) navigator.vibrate(ms); } catch { /* a device that cannot answer is silent */ }
}

export function composeRepository(shell: Shell, chrome: Chrome, hooks: RepositoryHooks): Repository {
  const { api } = shell.transport;
  const toast = (message: unknown, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };
  const presentError = (error: unknown): void => { shell.presentError(error); };

  /*
   * The workspace (features/workbench/workspace.ts). Everything on screen
   * that belongs to one repository is cleared together when another is
   * opened -- before the first await, so no section is drawn with the last
   * repository's findings under the new one's name, and every request still
   * in flight for it lands on a view that is no longer its own and is
   * dropped. Refresh reads the tool open again, and another branch draws
   * again the tools that belong to one.
   */
  const workspace = createWorkspace({
    tab: () => hooks.currentTab(),
    views: hooks.views,
    tree: { forgetIndex: () => { state.fileIndex = null; }, load: () => { void loadTree('', need('#tree'), true); } },
    commits: hooks.commits,
    reread: hooks.reread,
    redraw: hooks.redraw,
    file: () => state.file,
    openFile: path => { void hooks.openFile(path); }
  });

  /*
   * A repository opened into the workbench (features/repositories/repository-opener.ts):
   * the last one let go of first, named as typed then as the provider spells
   * it, read-only when it is somebody else's, its trust summary drawn for it
   * alone (repository-trust.ts), and a failure back to the list with focus on
   * what was pressed. Resolves true when this repository is the one open at
   * the end, false when it could not be opened, and null when another was
   * opened meanwhile -- that open owns the workbench.
   */
  const opener = createRepositoryOpener({
    state,
    api: path => api(path),
    arriving: () => hooks.arriving(),
    pressed: () => {
      const active = document.activeElement;
      return active instanceof HTMLElement && active !== document.body ? active : null;
    },
    showPage: name => chrome.showPage(name),
    resetViews: () => workspace.resetViews(),
    emptyWorkbench: () => {
      fileTree.wait(need('#tree'));
      hooks.emptyWorkbench();
    },
    name: (owner, repo) => nameRepository(find('#workRepoName'), document, owner, repo),
    badges: (privateRepo, visitor) => {
      need('#workPrivateBadge').hidden = !privateRepo;
      need('#workVisitorBadge').hidden = !visitor;
      document.body.classList.toggle('repo-visitor', visitor);
    },
    readOnly: visitor => { editor(state.cm)?.setOption('readOnly', visitor); },
    branches: (names, defaultBranch) => {
      fillBranchSelect(document, need<HTMLSelectElement>('#branchSelect'), names, defaultBranch);
      fillBranchSelect(document, need<HTMLSelectElement>('#cmpBase'), names, defaultBranch);
      fillBranchSelect(document, need<HTMLSelectElement>('#cmpHead'), names, names.find(name => name !== defaultBranch) || defaultBranch);
    },
    arrive: () => {
      header.refreshShield();
      hooks.switchTab('editor');
      void loadTree('', need('#tree'), true);
      void refreshRate();
      hooks.saveRoute();
    },
    drawTrust: summary => TrustUI.renderSummary(summary),
    presentError,
    star: (work, starred) => pageStore.mutate('work', () => { if (isEntry(work)) work.starred = starred; }),
    storage: () => localStorage
  });
  const open = (owner: string, repo: string): Promise<boolean | null> => opener.open(owner, repo);
  function forget(): void {
    opener.forget();
    hooks.forgetWork();
  }

  /*
   * A security tool chosen before a repository is: rather than refusing, it
   * asks which one, and lands in the tool (features/repositories/repository-picker.ts
   * and repository-picker-controller.ts). The recent list is names only,
   * under the nv_recent: prefix the account-boundary purge removes.
   */
  const picker = createRepositoryPicker({
    state,
    api: path => api(path),
    modal: request => shell.modal(request),
    owner: () => shell.dialog.owner(),
    closeModal: confirmed => shell.dialog.close(confirmed),
    okButton: () => find<HTMLButtonElement>('#modalOk'),
    railMark: target => find(`.nv-rail-item[data-rail="${target}"] .nv-rail-i`)?.outerHTML ?? '',
    coarse: () => Boolean(window.matchMedia && window.matchMedia('(pointer: coarse)').matches),
    doc: document,
    sigil: fullName => RepoSigil.render(fullName),
    timeAgo: iso => timeAgo(typeof iso === 'string' ? iso : null),
    host: () => sessionHost(),
    recent: () => recentRepositories(() => localStorage),
    reference: text => repositoryReference(text),
    append: fresh => pageStore.mutate('repos', repos => { repos.push(...fresh); }),
    open: (owner, name) => open(owner, name),
    switchTab: tool => hooks.switchTab(tool)
  });

  /*
   * The repository header's controls (features/repositories/repository-header-controller.ts
   * and repository-branches.ts): the repository read again and laid over the
   * one open in place, the branch chosen and its shield, a branch created and
   * switched to, the star and the archive.
   */
  const header = createRepositoryHeader({
    state,
    api: (path, options) => api(path, options),
    mutateWork: change => pageStore.mutate('work', work => { if (isEntry(work)) change(work); }),
    doc: document,
    branchSelect: () => need<HTMLSelectElement>('#branchSelect'),
    compareBase: () => need<HTMLSelectElement>('#cmpBase'),
    compareHead: () => need<HTMLSelectElement>('#cmpHead'),
    shield: () => find('#branchShield'),
    modal: request => shell.modal(request),
    newBranchName: () => need<HTMLInputElement>('#nbName').value,
    toast,
    presentError,
    haptic: () => haptic(),
    closeDrawer: () => hooks.closeDrawer(),
    closeFile: () => hooks.closeFile(),
    reloadTree: () => workspace.reloadTree(),
    reloadView: () => workspace.reloadView(),
    forget: () => shell.transport.cache.clear(),
    resetCommits: () => workspace.resetCommits(),
    branchChanged: () => workspace.branchChanged(),
    refreshRate: () => { void refreshRate(); },
    saveRoute: () => hooks.saveRoute()
  });
  need('#syncBtn').addEventListener('click', () => { void header.sync(); });
  const branchSelect = need<HTMLSelectElement>('#branchSelect');
  branchSelect.addEventListener('change', () => { void header.changeBranch(branchSelect.value); });
  need('#newBranchBtn').addEventListener('click', () => { void header.createBranch(); });
  need('#refreshTreeBtn').addEventListener('click', () => workspace.reloadTree());
  need('#zipBtn').addEventListener('click', () => header.downloadZip());

  /* The files card stepping aside on a desk (features/workbench/files-panel.ts). */
  const filesPanel = createFilesPanel({
    storage: () => localStorage,
    workspace: () => find('#page-work .workspace'),
    side: () => find('#side'),
    toggle: () => find<HTMLButtonElement>('#filesToggle'),
    mobile: () => window.matchMedia('(max-width:900px)').matches,
    onWork: () => Boolean(find('#page-work')?.classList.contains('active')),
    active: () => document.activeElement
  });
  find('#filesToggle')?.addEventListener('click', () => filesPanel.set(!filesPanel.hidden()));
  find('#filesCollapse')?.addEventListener('click', () => filesPanel.set(true));
  document.addEventListener('keydown', event => filesPanel.shortcut(event));
  window.addEventListener('resize', () => filesPanel.apply());
  filesPanel.apply();

  /* The provider's rate, said beside the header once a repository is open. */
  async function refreshRate(): Promise<void> {
    try {
      const rate = record(await api('/api/rate'));
      const chip = need('#rateChip');
      chip.hidden = false;
      need('#rateVal').textContent = `${String(rate?.remaining)}/${String(rate?.limit)}`;
      chip.style.color = Number(rate?.remaining) < 200 ? 'var(--amber)' : '';
    } catch { /* the rate is a courtesy: unread, it is not said */ }
  }

  /*
   * The file tree (features/workbench/file-tree.ts): a folder read and drawn,
   * a folder opened in place, a file opened, the editor told whether there is
   * anything to pick; a reading for another repository, branch or a later
   * read dropped. An entry's menu (features/workbench/item-menu.ts): open,
   * rename, download, protect and delete, heard by that menu alone and
   * carried out on the repository it was opened on.
   */
  const itemMenu = createItemMenu({
    doc: document,
    body: () => find('#modalBody'),
    renameTo: () => need<HTMLInputElement>('#rnTo2').value,
    modal: request => shell.modal(request),
    closeModal: confirmed => shell.dialog.close(confirmed),
    capabilities: body => { CapabilityUI.apply(body instanceof HTMLElement ? body : document); },
    isProtected: path => hooks.isProtected(path),
    work: () => state.work,
    api: (path, options) => api(path, options),
    guardedWrite: extra => guardedWrite(extra),
    rememberHead: commit => rememberHead(commit),
    toast,
    openFile: path => hooks.openFile(String(path)),
    fileOpen: () => state.file,
    closeFile: () => hooks.closeFile(),
    reloadTree: () => workspace.reloadTree(),
    deleteFolder: path => hooks.deleteFolder(path),
    moveFolder: path => hooks.moveFolder(path),
    toggleProtect: path => hooks.toggleProtect(path),
    haptic: ms => haptic(ms),
    timers: { set: (run, ms) => setTimeout(run, ms), clear: handle => clearTimeout(typeof handle === 'number' ? handle : undefined) }
  });
  const fileTree = createFileTree({
    doc: document,
    $: selector => find(selector),
    rows: () => findAll('.tree-item'),
    shownRows: () => findAll('#tree [role="treeitem"]').filter(row => row.getClientRects().length > 0),
    api: path => api(path),
    work: () => state.work,
    visiting: () => visiting(),
    size: bytes => formatSize(typeof bytes === 'number' ? bytes : null),
    attachMenu: (row, entry) => itemMenu.attach(row, entry),
    openFile: path => hooks.openFile(String(path)),
    find: words => { state.pendingFind = words; },
    closeDrawer: () => hooks.closeDrawer()
  });
  const loadTree = (dirPath: string, host: TreeHost, isRoot: boolean): Promise<void> => fileTree.load(dirPath, host, isRoot);
  /*
   * Code search (features/workbench/file-tree.ts): the paths whose contents
   * match, in the tree's place, each opening its file with the words to find.
   */
  const codeSearch = need<HTMLInputElement>('#codeSearch');
  codeSearch.addEventListener('keydown', event => {
    if (event.key === 'Enter') void fileTree.search(codeSearch.value, need('#tree'));
  });

  return Object.freeze({ workspace, opener, picker, header, filesPanel, fileTree, open, forget, loadTree, refreshRate });
}

/* A record the page keeps, changed inside the store's own change of it. */
function isEntry(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}
