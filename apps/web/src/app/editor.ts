/*
 * The editor, composed: the editor itself, made once and kept clear of a
 * phone's bottom navigation; a file opened in it, previewed or offered as a
 * download; the views of the file open -- the editor, a Markdown file's
 * preview, the diff of unsaved edits; a file's unsaved draft and the files
 * opened lately; find and replace in the file; a file's own actions; and the
 * staged changes with their reviewed commit. What it asks of the rest of the
 * page is handed in by `hooks`, and asked for only when it is needed, by
 * which time the rest is composed.
 */

import CodeMirror from '../components/code-editor.ts';
import { META_ICON } from '../components/icons.ts';
import { drawMarkdown } from '../components/markdown.ts';
import { capabilityWithdrawn, pageStore, state } from '../platform/page-state.ts';
import { localStore } from '../platform/storage.ts';
import { formatSize, textFromBase64, timeAgo } from '../platform/text.ts';
import { createFileOpener, isOpenFile } from '../features/workbench/file-opener.ts';
import type { FileOpener, OpenFile } from '../features/workbench/file-opener.ts';
import { createEditorViews } from '../features/workbench/editor-views.ts';
import type { EditorViews } from '../features/workbench/editor-views.ts';
import { createDrafts, recentFiles, rememberRecent as rememberRecentFile } from '../features/workbench/drafts.ts';
import type { DraftPlace, Drafts } from '../features/workbench/drafts.ts';
import { createFindReplace } from '../features/workbench/find-replace.ts';
import type { FindReplace } from '../features/workbench/find-replace.ts';
import { createFileActions } from '../features/workbench/file-actions.ts';
import type { FileActions } from '../features/workbench/file-actions.ts';
import { createStagedChanges, isStagedChange } from '../features/workbench/staged-changes.ts';
import type { StagedChange, StagedChanges } from '../features/workbench/staged-changes.ts';
import { branchProtected as isProtectedBranch } from '../features/repositories/repository-branches.ts';
import type { Shell } from './shell.ts';
import type { Repository } from './repository.ts';
import { find, need, record } from './dom.ts';
import { branchHead, guardedWrite, rememberHead, visiting } from './work.ts';
import { PRODUCT_NAME } from './product.ts';

export interface EditorHooks {
  /* The editor's section shown, and the address written for the file open. */
  readonly showEditor: () => void;
  readonly saveRoute: () => void;
  /* A write the provider could not be reached for, queued for when it can. */
  readonly queueCommit: (op: Record<string, unknown>, error: unknown) => Promise<unknown>;
  /* The phone's file drawer closed. */
  readonly closeDrawer: () => void;
}

export interface PageEditor {
  /* The editor, made the first time it is asked for. */
  readonly ensure: () => CodeMirror.Editor;
  readonly fileOpener: FileOpener;
  readonly views: EditorViews;
  readonly drafts: Drafts;
  readonly findReplace: FindReplace;
  readonly actions: FileActions;
  readonly staged: StagedChanges;
  /* A file opened in the editor, and the file open closed. */
  readonly openFile: (path: string) => Promise<void>;
  readonly closeFile: () => void;
  /* The files the open repository had open lately. */
  readonly recents: () => string[];
}

const text = (value: unknown): string => (typeof value === 'string' ? value : '');

/* The file open, as its opener made it; null with none. */
function fileOpen(): OpenFile | null {
  return isOpenFile(state.file) ? state.file : null;
}
/* The staged changes, as the staged changes made them; none when what is held is not theirs. */
function stagedList(): StagedChange[] {
  return state.staged.every(isStagedChange) ? state.staged : [];
}
/* The open repository, as a draft and a recent file are kept under it; null with none open. */
function workPlace(): DraftPlace | null {
  const work = record(state.work);
  return work && work.repo ? { owner: text(work.owner), repo: text(work.repo), branch: text(work.branch) } : null;
}

/*
 * On a phone the editor runs down behind the bottom navigation until the
 * page is scrolled to its end, and CodeMirror only knows its own box: a
 * cursor moved to the last line, a search hit or a jump to a line landed
 * under the navigation, where it could not be seen or tapped. After any
 * cursor move, a cursor that sits under the navigation is scrolled clear of
 * it, inside the editor.
 */
function keepCursorClearOfNav(editor: CodeMirror.Editor): void {
  const nav = find('#bottomNav');
  /* offsetParent is always null for a fixed element; a laid-out box is the test. */
  if (!nav || !nav.getClientRects().length) return;
  const limit = nav.getBoundingClientRect().top - 12;
  const cursor = editor.cursorCoords(null, 'window');
  if (cursor.bottom <= limit) return;
  const info = editor.getScrollInfo();
  editor.scrollTo(null, Math.min(info.height - info.clientHeight, info.top + (cursor.bottom - limit)));
}

export function composeEditor(shell: Shell, repository: Repository, hooks: EditorHooks): PageEditor {
  const { api, ensureCsrfToken } = shell.transport;
  const toast = (message: unknown, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };
  const { overlayOpen, openOverlay, closeOverlay } = shell.overlays;
  /* The open file's actions offered: committed, staged, and its unsaved edits compared. */
  /* Committing and staging write to the repository: where the deployment no longer serves that, both stay disabled (C2). */
  const editable = (on: boolean): void => {
    const writes = on && !capabilityWithdrawn('write');
    need<HTMLButtonElement>('#commitFileBtn').disabled = !writes;
    need<HTMLButtonElement>('#stageFileBtn').disabled = !writes;
  };
  const edited = (): void => {
    editable(true);
    need<HTMLButtonElement>('#diffBtn').disabled = false;
  };
  const reloadTree = (): void => { state.fileIndex = null; void repository.loadTree('', need('#tree'), true); };

  /* The editor itself, once made. */
  let made: CodeMirror.Editor | null = null;
  function ensure(): CodeMirror.Editor {
    if (made) return made;
    const host = need('#editorHost');
    const editor = CodeMirror(host, {
      value: '', lineNumbers: true, theme: state.settings.editorTheme,
      lineWrapping: !!state.settings.wrap, viewportMargin: 50,
      readOnly: visiting()
    });
    made = editor;
    state.cm = editor;
    editor.on('cursorActivity', moved => requestAnimationFrame(() => keepCursorClearOfNav(moved)));
    editor.on('change', () => {
      const file = fileOpen();
      if (file && !file.binary && !file._loading) {
        pageStore.mutate('file', () => { const open = fileOpen(); if (open) open.dirty = true; });
        edited();
        drafts.save();
      }
    });
    /*
     * A restored route can open its file while the view transition still
     * hides the workspace. Refresh when its host actually acquires a laid-out
     * size; a fixed 30 ms delay can leave CodeMirror blank in WebKit after
     * reload.
     */
    let measuredWidth = 0;
    let measuredHeight = 0;
    let refreshFrame = 0;
    const editorSize = new ResizeObserver(entries => {
      const box = entries[0]?.contentRect;
      if (!box || (box.width === measuredWidth && box.height === measuredHeight)) return;
      measuredWidth = box.width;
      measuredHeight = box.height;
      cancelAnimationFrame(refreshFrame);
      if (box.width > 0 && box.height > 0) refreshFrame = requestAnimationFrame(() => editor.refresh());
    });
    editorSize.observe(host);
    return editor;
  }
  /* The editor's text now; nothing before it is made. */
  const editorText = (): string => (made ? made.getValue() : '');

  /*
   * A file's unsaved draft, kept under its repository, branch and path and
   * offered when the file opens again, and the files a repository had open
   * lately (features/workbench/drafts.ts).
   */
  const drafts = createDrafts({
    storage: () => localStore(),
    place: () => workPlace(),
    epoch: () => state.uiEpoch,
    file: () => fileOpen(),
    text: () => editorText(),
    now: () => Date.now(),
    later: (run, ms) => setTimeout(run, ms),
    cancel: timer => clearTimeout(typeof timer === 'number' ? timer : undefined),
    document,
    anchor: () => find('.editor-bar'),
    ago: iso => timeAgo(iso),
    restored: content => {
      ensure().setValue(content);
      pageStore.mutate('file', () => { const open = fileOpen(); if (open) open.dirty = true; });
      edited();
      toast('Draft restored', 'ok');
    }
  });
  /* A page hidden can be ended without being told it is left: a waiting draft is written as it is hidden, too. */
  window.addEventListener('pagehide', () => drafts.flush());
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') drafts.flush(); });
  const recents = (): string[] => recentFiles(localStore(), workPlace());

  /*
   * Find and replace in the file open (features/workbench/find-replace.ts):
   * every match marked, stepped through either way, searched again as the
   * file is edited; replaced one at a time or all, never in a file the reader
   * cannot change.
   */
  const findReplace = createFindReplace({
    editor: () => made,
    elements: () => ({
      bar: need('#findBar'), input: need<HTMLInputElement>('#findInput'), count: need('#findCount'),
      matchCase: need<HTMLButtonElement>('#findCase'), regex: need<HTMLButtonElement>('#findRegex'),
      replaceRow: need('#replaceRow'), replacement: need<HTMLInputElement>('#replaceInput')
    }),
    place: () => {
      const bar = find('.editor-bar');
      if (!bar) return;
      /* The bar's own sticky offset, which is 0 where the editor's pane scrolls by itself. */
      const barTop = parseFloat(getComputedStyle(bar).top);
      const topOff = (Number.isFinite(barTop) ? barTop : 74) + bar.offsetHeight;
      need('#findBar').style.setProperty('--findtop', `${topOff}px`);
    },
    showEditor: () => hooks.showEditor(),
    active: () => document.activeElement,
    toast: (message, kind) => toast(message, kind),
    later: (run, ms) => setTimeout(run, ms),
    cancel: timer => clearTimeout(typeof timer === 'number' ? timer : undefined)
  });

  /* The views of the file open -- the editor, a Markdown file's preview, the diff of unsaved edits -- one shown at a time (features/workbench/editor-views.ts). */
  const views = createEditorViews({
    document,
    elements: () => ({
      host: need('#editorHost'), preview: need('#mdPreview'), previewButton: need('#mdPreviewBtn'),
      diff: need('#editDiff'), diffBody: need('#editDiffBody'), diffButton: need('#diffBtn')
    }),
    original: () => text(fileOpen()?.original),
    text: () => editorText(),
    /* The same rules as provider text: a file's <style> or inline style would restyle the workbench around it. */
    markdown: (host, source) => drawMarkdown(host, source),
    refresh: () => { setTimeout(() => made?.refresh(), 30); }
  });

  /*
   * A file opened in the editor, previewed, offered as a download, or closed
   * (features/workbench/file-opener.ts): each open in its own turn, so a file
   * answered after another was opened changes nothing, and the file asked
   * for is the file open from the moment it is asked for.
   */
  const fileOpener = createFileOpener({
    api: path => api(path),
    work: () => state.work,
    editor: () => ensure(),
    mode: path => CodeMirror.findModeByFileName(path) ?? null,
    decode: base64 => textFromBase64(base64),
    size: bytes => formatSize(typeof bytes === 'number' ? bytes : null),
    file: {
      set: file => { drafts.flush(); state.file = file; },
      mutate: change => pageStore.mutate('file', () => { const open = fileOpen(); if (open) change(open); })
    },
    ui: {
      shell: (path, markdown) => {
        need('#editorEmpty').hidden = true;
        need('#editorShell').hidden = false;
        need('#filePath').textContent = path;
        need('#fileSize').textContent = '';
        need('#binaryPreview').hidden = true;
        need<HTMLButtonElement>('#diffBtn').disabled = true;
        need('#mdPreviewBtn').hidden = !markdown;
        views.reset();
      },
      closed: () => { need('#editorShell').hidden = true; need('#editorEmpty').hidden = false; },
      size: label => { need('#fileSize').textContent = label; },
      preview: html => {
        need('#editorHost').style.display = 'none';
        const preview = need('#binaryPreview');
        preview.hidden = false;
        preview.innerHTML = html;
      },
      commitable: on => editable(on)
    },
    closeFind: () => findReplace.close(),
    removeDraftBar: () => drafts.removeBar(),
    showEditor: () => hooks.showEditor(),
    remember: path => rememberRecentFile(localStore(), workPlace(), path),
    saveRoute: () => hooks.saveRoute(),
    offerDraft: (path, loaded) => drafts.offer(path, loaded),
    takeFind: () => { const words = state.pendingFind; state.pendingFind = null; return typeof words === 'string' && words ? words : null; },
    openFind: words => findReplace.open(words),
    toast: (message, kind) => toast(message, kind),
    later: (run, ms) => { setTimeout(run, ms); }
  });
  const openFile = (path: string): Promise<void> => fileOpener.open(path);
  const closeFile = (): void => fileOpener.close();
  find('#findBtn')?.addEventListener('click', () => { const file = fileOpen(); if (file && !file.binary) findReplace.open(); });
  need('#mdPreviewBtn').addEventListener('click', () => views.togglePreview());
  need('#diffBtn').addEventListener('click', () => views.toggleDiff());

  /*
   * The staged changes, their panel and their reviewed commit
   * (features/workbench/staged-changes.ts): what is committed is what was
   * reviewed, and once the provider has taken it, it is said and no longer
   * staged, whatever changed while it was out.
   */
  const staged = createStagedChanges({
    api: (path, options) => api(path, options),
    work: () => state.work,
    epoch: () => state.uiEpoch,
    identity: () => state.me,
    staged: () => stagedList(),
    setStaged: changes => { state.staged = changes; },
    mutateStaged: change => pageStore.mutate('staged', () => change(stagedList())),
    headSha: () => branchHead(),
    rememberHead: (commit, branch) => rememberHead(commit, branch),
    decode: base64 => textFromBase64(base64),
    modal: request => shell.modal(request),
    ensureCsrf: () => ensureCsrfToken(),
    queueCommit: (op, error) => hooks.queueCommit(op, error),
    presentError: error => { shell.presentError(error); },
    toast: (message, kind) => toast(message, kind),
    reloadTree: () => reloadTree(),
    refreshRate: () => { void repository.refreshRate(); },
    productName: PRODUCT_NAME,
    closeIcon: META_ICON.close,
    ui: {
      count: n => { const count = need('#stagedCount'); count.hidden = !n; count.textContent = String(n); },
      list: () => need('#stageList'),
      row: () => document.createElement('div'),
      message: () => need<HTMLInputElement>('#stageMsg').value,
      clearMessage: () => { need<HTMLInputElement>('#stageMsg').value = ''; },
      busy: on => {
        const button = need<HTMLButtonElement>('#stageCommitBtn');
        button.disabled = on;
        button.textContent = on ? 'Preparing review\u2026' : 'Review staged changes';
      },
      isOpen: () => overlayOpen(need('#stageScrim')),
      open: () => openOverlay(need('#stageScrim')),
      close: () => closeOverlay(need('#stageScrim')),
      active: () => document.activeElement,
      /* Focus is given back only from within the panel, and never into a dialog: one closing is inert, one open holds the focus. */
      returnable: (element): element is HTMLElement | SVGElement => element instanceof HTMLElement || element instanceof SVGElement,
      holdsFocus: () => need('#stageScrim').contains(document.activeElement),
      /* On nothing, the page's body, or the dialog just dismissed. */
      lost: () => !document.activeElement || document.activeElement === document.body || need('#scrim').contains(document.activeElement),
      commitButton: () => need<HTMLButtonElement>('#stageCommitBtn'),
      closeButton: () => need<HTMLButtonElement>('#stageClose')
    }
  });

  /*
   * A file's own actions in the editor (features/workbench/file-actions.ts):
   * each belongs to the file it was asked for, and a commit marks committed
   * only what it sent, so an edit made while it is out stays an edit.
   */
  const actions = createFileActions({
    api: (path, options) => api(path, options),
    work: () => state.work,
    epoch: () => state.uiEpoch,
    file: () => fileOpen(),
    mutateFile: change => pageStore.mutate('file', () => { const open = fileOpen(); if (open) change(open); }),
    text: () => editorText(),
    modal: request => shell.modal(request),
    modalOwner: () => shell.dialog.owner(),
    modalBody: html => { need('#modalBody').innerHTML = html; },
    value: selector => find<HTMLInputElement>(selector)?.value ?? null,
    checked: selector => Boolean(find<HTMLInputElement>(selector)?.checked),
    protectedBranch: name => isProtectedBranch(state.work, name),
    guardedWrite: body => guardedWrite(body),
    headSha: () => branchHead(),
    rememberHead: commit => rememberHead(commit),
    refreshMetadata: () => repository.header.refresh(),
    refreshRate: () => { void repository.refreshRate(); },
    drafts: {
      clear: path => drafts.drop(path),
      keep: (path, kept) => drafts.keep(path, kept),
      removeBar: () => drafts.removeBar()
    },
    commitable: on => editable(on),
    safePassage: (error, change) => shell.takeSafePassage(error, change),
    queueCommit: (op, error) => hooks.queueCommit(op, error),
    presentError: error => { shell.presentError(error); },
    stage: change => staged.add(change),
    openStage: () => staged.open(),
    closeDrawer: () => hooks.closeDrawer(),
    closeFile: () => closeFile(),
    openFile: path => openFile(path),
    reloadTree: () => reloadTree(),
    timeAgo: at => timeAgo(typeof at === 'string' ? at : null),
    toast: (message, kind) => toast(message, kind)
  });
  need('#commitFileBtn').addEventListener('click', () => { void actions.commit(); });
  need('#stageFileBtn').addEventListener('click', () => actions.stage());
  need('#deleteFileBtn').addEventListener('click', () => { void actions.remove(); });
  need('#renameFileBtn').addEventListener('click', () => { void actions.rename(); });
  need('#fileHistoryBtn').addEventListener('click', () => { void actions.history(); });
  need('#newFileBtn').addEventListener('click', () => { void actions.create(); });

  need('#stagedBtn').addEventListener('click', () => staged.open());
  need('#stageClose').addEventListener('click', () => staged.close());
  need('#stageScrim').addEventListener('click', event => { if (event.target === need('#stageScrim')) staged.close(); });
  need('#stageCommitBtn').addEventListener('click', () => { void staged.commit(); });

  /* Find and replace's own controls. */
  const findInput = need<HTMLInputElement>('#findInput');
  findInput.addEventListener('input', () => findReplace.typed());
  findInput.addEventListener('keydown', event => { if (findReplace.key(event, false)) event.preventDefault(); });
  need<HTMLInputElement>('#replaceInput').addEventListener('keydown', event => { if (findReplace.key(event, true)) event.preventDefault(); });
  need('#findNext').addEventListener('click', () => findReplace.step(1));
  need('#findPrev').addEventListener('click', () => findReplace.step(-1));
  need('#findClose').addEventListener('click', () => findReplace.close());
  need('#findCase').addEventListener('click', () => findReplace.toggleCase());
  need('#findRegex').addEventListener('click', () => findReplace.toggleRegex());
  need('#replaceOne').addEventListener('click', () => findReplace.replaceOne());
  need('#replaceAll').addEventListener('click', () => findReplace.replaceAll());

  return Object.freeze({ ensure, fileOpener, views, drafts, findReplace, actions, staged, openFile, closeFile, recents });
}
