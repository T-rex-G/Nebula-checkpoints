/* ============================================================
   NEBULAVERSE-X — app.js
   ============================================================ */
'use strict';
import * as findingsInbox from '../features/findings/findings-model.ts';
import { createFileOpener } from '../features/workbench/file-opener.ts';
import { createFileActions } from '../features/workbench/file-actions.ts';
import { createStagedChanges } from '../features/workbench/staged-changes.ts';
import { createCommandPalette } from '../features/workbench/command-palette.ts';
import { paletteCommands } from '../features/workbench/palette-commands.ts';
import { createSections, createLazyView } from '../features/workbench/sections.ts';
import { createLayer, createPageKeys, keepTab } from '../features/workbench/workbench-layers.ts';
import { createTimeMachine } from '../features/workbench/time-machine.ts';
import { createFindReplace } from '../features/workbench/find-replace.ts';
import { createHistoryActions } from '../features/workbench/history-actions.ts';
import { createBranchManager } from '../features/workbench/branch-manager.ts';
import { createDrafts, recentFiles, rememberRecent as rememberRecentFile } from '../features/workbench/drafts.ts';
import { createEditorViews } from '../features/workbench/editor-views.ts';
import DOMPurify from 'dompurify';
import { marked } from 'marked';
import CodeMirror from '../components/code-editor.ts';
import { anchorOverlayOrigin } from '../components/overlay-origin.ts';
import { renderDiffFiles as drawDiffFiles } from '../components/diff-view.ts';
import { installSegmentKeys, selectSegment as markSegment, settleSegment } from '../components/segments.ts';
import { isRepositoryTool } from '../features/shell/rail.ts';
import { createRouteSync } from '../features/shell/route-sync.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import { createZipIntake, walkDropped } from '../features/workbench/zip-intake.ts';
import { createBatchCommit } from '../features/workbench/batch-commit.ts';
import { createUploadQueue, atPlace, placingFor } from '../features/workbench/upload-queue.ts';
import { createFileUpload, createFolderIndex, gitBlobSha } from '../features/workbench/file-upload.ts';
import { createUploadDrop, createUploadCards } from '../features/workbench/upload-panel.ts';
import { createActionRuns } from '../features/workbench/action-runs.ts';
import { createUploadChoices } from '../features/workbench/upload-choices.ts';
import { createCommitList } from '../features/workbench/commit-list.ts';
import { createPullList } from '../features/workbench/pull-list.ts';
import { createPullGate, renderPullGate } from '../features/workbench/pull-gate.ts';
import { createPullDetail } from '../features/workbench/pull-detail.ts';
import { createIssueList } from '../features/workbench/issue-list.ts';
import { createIssueDetail } from '../features/workbench/issue-detail.ts';
import { createReleaseList } from '../features/workbench/release-list.ts';
import { createComparison } from '../features/workbench/compare-view.ts';
import { createReveal } from '../components/reveal.ts';
import { createQueueStore, openQueueDatabase } from '../features/workbench/commit-queue-store.ts';
import { createOfflineQueue, offlineError } from '../features/workbench/offline-queue.ts';
import { currentRoute, formatRoute, onRouteChange, parseRoute, writeRoute } from '../platform/router.ts';
import { pageStore, state } from '../platform/page-state.ts';
import { composeShell } from '../app/shell.ts';
import { composeChrome } from '../app/chrome.ts';
import { composeSession } from '../app/session.ts';
import { composeHome } from '../app/home.ts';
import { composeRepository } from '../app/repository.ts';
import { composeSecurity } from '../app/security.ts';
import { composeSafeguards } from '../app/safeguards.ts';
import { PRODUCT_NAME as NV_PRODUCT_NAME } from '../app/product.ts';
import { branchHead as currentHeadSha, guardedWrite, rememberHead, visiting as visitingRepository, workPath as wPath } from '../app/work.ts';
import { requireGithubIdentity } from '../features/access/session.ts';
import { escapeHtml as esc } from '../platform/html.ts';
import { formatSize as fmtSize, textFromBase64 as b64ToUtf8, timeAgo } from '../platform/text.ts';
import { localStore as offlineStorage } from '../platform/storage.ts';
import { EMPTY_ICON, META_ICON } from '../components/icons.ts';
import { pickTool } from '../features/repositories/repository-picker.ts';
import { branchProtected as isProtectedBranch, fillBranchSelect as fillBranches } from '../features/repositories/repository-branches.ts';
import { DISPOSITION_WORDS as EXPOSURE_DISPOSITION_WORDS, ruleLabel as exposureRuleLabel } from '../features/exposure/exposure-words.ts';
import { auditMoment } from '../features/uranus/audit-triage-controller.ts';
import { VISITOR_TABS } from '../features/repositories/recent-repositories.ts';

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const isMobile = () => window.matchMedia('(max-width:900px)').matches;


/* ---------------- fetch helper (platform/transport.ts) ---------------- */
/*
 * The page's shell (app/shell.ts): every request it makes, a sensitive action
 * authorized once, its short notices, Safe Passage, the overlays' motion and
 * the one dialog. A write refused because its branch moved reads the
 * repository again; an alpha session that ended or was revoked clears the
 * page and shows why before the refusal reaches the caller.
 */
const shell = composeShell({
  onBranchChanged: () => { if (state.work) queueMicrotask(() => refreshRepoMetadata().catch(() => {})); },
  onAlphaEnded: code => reader.alphaEnded(code),
  repository: () => (state.work ? wPath() : null),
  dialogClosed: () => floatingActions.settle()
});
const { transport, stepUp, takeSafePassage, dialog } = shell;
const { api, apiCached, ensureCsrfToken, clearCsrfToken } = transport;
function stepUpApi(action, scope, path, opts, label) { return stepUp.send(action, scope, path, opts, label); }

/* ---------------- toasts ---------------- */
function hapt(ms = 8) { try { if (navigator.vibrate) navigator.vibrate(ms); } catch {} }
/*
 * A segmented control is a set of choices, and which one is chosen was carried
 * only by an .active class -- visible, but silent. Selection moves through
 * here so the class and the announced state cannot drift apart at any of the
 * places that repaint one.
 */
function selectSegment(groupSelector, isChosen) {
  markSegment($(groupSelector), isChosen);
}
/*
 * And each is a radio group by keyboard (components/segments.ts): one stop for
 * Tab, the choice made, and the arrow keys moving to the next choice that can
 * be made and making it.
 */
for (const group of $$('.seg[role="radiogroup"]')) settleSegment(group);
installSegmentKeys(document);

function toast(msg, kind = '') { return shell.toast(msg, kind); }
function presentError(error) { return shell.presentError(error); }
const { overlayOpen, openOverlay, closeOverlay, anyOverlayClosing } = shell.overlays;
/* A shared scrim being open does not mean it still belongs to this request. */
function modalOwner() { return dialog.owner(); }
function modal(request) { return dialog.open(request); }
function closeModal(confirmed) { dialog.close(confirmed); }

/* ---------------- chrome ---------------- */
/*
 * The chrome around the screens (app/chrome.ts): the screens, one in view;
 * the rail and its drawer; the floating action; how the page looks; Settings,
 * with the GitHub App's part and the alpha's privacy actions; and the sign-in
 * screen's own panels.
 */
const chrome = composeChrome(shell, {
  leavingWorkbench: () => timeMachine.close(),
  offline: () => (state.work ? reader.isOfflineRepoEnabled() : null),
  setOffline: enabled => reader.setOfflineRepoEnabled(enabled),
  purgeLocalData: full => purgeLocalData(full),
  broadcastIdentityBoundary: () => broadcastIdentityBoundary(),
  signedOut: () => { state.me = null; closeModal(false); showSignIn(); },
  identityChanged: async () => {
    state.me = requireGithubIdentity(await api('/api/me'));
    state.caps = state.me.caps || null;
    applyCaps();
    setAvatar(state.me.avatar);
  }
});
const { pages, rail, floatingActions, look, githubApp, alphaPrivacy } = chrome;
/* Settles once the screen is the one showing. */
function showPage(name) { return chrome.showPage(name); }
function showSignIn() { chrome.showSignIn(); }
function openSettings() { return chrome.openSettings(); }
function paintFloatingAction(name) { floatingActions.paint(name); }
function loadSettings() { look.load(); }
function toggleTheme(origin) { look.toggleTheme(origin); }
function githubAppCallbackNotice() { githubApp.notice(); }
/* What to revoke by hand, after an account left the session. */
function showRevocationGuidance(guidance) { return alphaPrivacy.showRevocationGuidance(guidance); }

/* The address and the workbench, kept in step (features/shell/route-sync.ts). */
const routes = createRouteSync({
  page: () => pages.current(),
  work: () => state.work,
  tab: () => currentTab(),
  file: () => (state.file && state.file.path ? state.file.path : null),
  signedIn: () => !!state.me,
  hash: () => location.hash,
  currentRoute: () => currentRoute(),
  parseRoute: hash => parseRoute(hash),
  formatRoute: route => formatRoute(route),
  writeRoute: (route, options) => writeRoute(route, options),
  findingsOffered: () => findingsOffered(),
  showFindings: query => showFindings(findingsInbox.parseFilters(query)),
  openRepo: (owner, repo) => openRepo(owner, repo),
  branches: () => { const select = $('#branchSelect'); return select ? [...select.options].map(option => option.value) : []; },
  selectBranch: branch => {
    const select = $('#branchSelect');
    select.value = branch;
    select.dispatchEvent(new Event('change'));
  },
  startOnBranch: branch => {
    pageStore.mutate('work', work => { work.branch = branch; });
    $('#branchSelect').value = branch;
    state.fileIndex = null;
    loadTree('', $('#tree'), true);
  },
  switchTab: tab => switchTab(tab),
  openFile: path => openFile(path)
});
function saveRoute(push = false) { routes.save(push); }
onRouteChange(() => { void routes.apply(); });
function restoreRoute() { return routes.restore(); }

/* ================= AUTH ================= */
/*
 * Who the page is for (app/session.ts): the start, signing in and out, the
 * accounts of the session, what this browser holds for a reader and lets go
 * of when the reader changes, the repositories kept for offline use, what
 * the deployment and the account allow, and the bell.
 */
const reader = composeSession(shell, chrome, {
  offerUploads: offer => uploadChoices.offered(offer),
  relabelUploads: () => uploadChoices.relabel(),
  restoreRoute: () => restoreRoute(),
  showOverview: arrive => showOverview(arrive),
  refreshSafety: () => refreshSafety(),
  flushQueue: () => flushQueue(),
  loadPosture: () => loadPosture(),
  loadSecurityPosture: () => loadSecurityPosture(),
  loadRepos: reset => loadRepos(reset),
  updateNetBar: () => updateNetBar(),
  isOfflineError: error => isOfflineError(error),
  clearActivityFeed: () => clearActivityFeed(),
  clearPosture: () => clearPosture(),
  clearGovernanceState: () => clearGovernanceState(),
  clearExposureState: () => clearExposureState(),
  clearAuditState: () => clearAuditState(),
  clearSiteScanState: () => clearSiteScanState(),
  forgetRepositoryWork: () => forgetRepositoryWork(),
  closeTimeMachine: () => timeMachine.close()
});
function purgeLocalData(full) { return reader.purgeLocalData(full); }
function broadcastIdentityBoundary() { reader.broadcastIdentityBoundary(); }
function applyCaps() { reader.applyCaps(); }
function setAvatar(url) { reader.setAvatar(url); }
function runCapabilityAction(feature, action) { return reader.runCapabilityAction(feature, action); }
function runtimeLimitsKnown() { return reader.runtimeLimitsKnown(); }
function loadRuntimeConfig() { return reader.loadRuntimeConfig(); }
$('#findBtn').addEventListener('click', () => { if (state.file && !state.file.binary) openFindPanel(); });

/* ================= REPOS ================= */
/*
 * The reader's home (app/home.ts): the overview, with its pulse, its readings
 * and its cards; the repositories, listed, filtered and opened; and a new
 * repository made.
 */
const home = composeHome(shell, chrome, {
  openRepo: (owner, repo) => openRepo(owner, repo),
  switchTab: tab => switchTab(tab),
  clearFindings: () => findings.clear(),
  invalidateFindings: () => findings.invalidate(),
  findingsOffered: () => findingsOffered(),
  showFindings: filters => showFindings(findingsInbox.parseFilters(filters)),
  loadPulls: () => loadPRs()
});
function loadRepos(reset) { return home.loadRepos(reset); }
function showOverview(arrive = true) { home.showOverview(arrive); }
function clearActivityFeed() { home.activityFeed.clear(); }
function invalidatePosture() { home.posture.invalidate(); }
function clearPosture() { home.posture.clear(); }
function loadPosture(force) { return home.posture.load(force); }
function loadSecurityPosture(force) { return home.posture.loadSecurity(force); }
function openRepositoryTool(owner, repo, tab) { return home.openRepositoryTool(owner, repo, tab); }

$('#backBtn').addEventListener('click', () => {
  if (state.staged.length && !confirm('You have staged changes that will be lost. Leave anyway?')) return;
  state.staged = []; renderStagedCount();
  showPage('repos');
});
/* ================= WORKSPACE ================= */
/*
 * The repository open in the workbench (app/repository.ts): opened, named and
 * let go of; another chosen when a tool asks for one; its header's controls;
 * the files card; the file tree and an entry's menu; and the provider's rate.
 * Each tool's views, cleared together when another repository is opened and
 * read again by Refresh, are named here.
 */
const repository = composeRepository(shell, chrome, {
  arriving: () => reader.arriving(),
  currentTab: () => currentTab(),
  switchTab: tab => switchTab(tab),
  views: [
    () => clearGovernanceState(),
    () => clearExposureState(),
    () => clearAuditState(),
    () => safeguards.reset(),
    () => { const view = neuralView.loaded(); if (view) view.reset(); }
  ],
  commits: { reset: () => commitList.clear(), load: () => commitList.load(true) },
  reread: {
    pulls: () => loadPRs(),
    issues: () => loadIssues(),
    releases: () => loadReleases(),
    actions: () => loadActions(),
    governance: () => loadGovernanceTwin(true),
    safeguards: () => renderSafeguards({ fresh: true }),
    exposure: () => loadExposure(),
    audit: () => rereadAudit(),
    neural: () => { const view = neuralView.loaded(); if (view) view.refresh(); }
  },
  redraw: {
    safeguards: () => renderSafeguards(),
    audit: () => paintAudit(),
    neural: () => { const view = neuralView.loaded(); if (view) view.refresh(); }
  },
  openFile: path => openFile(path),
  closeFile: () => closeFile(),
  emptyWorkbench: () => {
    closeFile();
    state.staged = []; renderStagedCount();
    state.fileIndex = null;
    ['#uploadQueue', '#actionsList'].forEach(s => { $(s).innerHTML = ''; });
    commitList.clear();
    pullList.clear();
    issueList.clear();
    releaseList.clear();
    comparison.clear();
    batchCommit.clear();
  },
  forgetWork: () => {
    batchCommit.clear();
    const view = neuralView.loaded();
    if (view) view.reset();
  },
  saveRoute: () => saveRoute(),
  closeDrawer: () => closeDrawer(),
  isProtected: path => isProtectedPath(path),
  moveFolder: path => moveFolderFlow(path),
  deleteFolder: path => deleteFolderFlow(path),
  toggleProtect: path => toggleProtect(path)
});
const { workspace, fileTree } = repository;
function forgetRepositoryWork() { repository.forget(); }
function openRepo(owner, repo) { return repository.open(owner, repo); }
function pickRepository(target, pickOptions = {}) { return repository.picker.pick(target, pickOptions); }
function refreshRepoMetadata() { return repository.header.refresh(); }
function toggleStar() { return repository.header.toggleStar(); }
function downloadZip() { repository.header.downloadZip(); }
function fillBranchSelect(select, names, selected) { fillBranches(document, select, names, selected); }
function branchProtected(name) { return isProtectedBranch(state.work, name); }
function reloadTree() { workspace.reloadTree(); }
function refreshRate() { return repository.refreshRate(); }
function loadTree(dirPath, host, isRoot) { return repository.loadTree(dirPath, host, isRoot); }

/*
 * The security tools (app/security.ts): governance at work; the Exposure
 * screen, its view and its controls; the safety record and the locked paths;
 * the deployed site's check; the repository audit with its kept history and
 * the team's decisions; and the findings inbox across the workspace.
 */
const security = composeSecurity(shell, chrome, {
  currentTab: () => currentTab(),
  switchTab: tab => switchTab(tab),
  openFile: path => openFile(path),
  showOverview: () => showOverview(),
  openRepositoryTool: (owner, repo, tool) => openRepositoryTool(owner, repo, tool),
  invalidatePosture: () => invalidatePosture(),
  openSafeguards: () => openSafeguards(),
  wroteRoute: route => routes.wrote(route)
});
const { findings, siteCheck } = security;
/*
 * Safeguards (app/safeguards.ts): the screen, a snapshot and a recovery, the
 * exports, the security scan, the branch's file index, a folder moved or
 * deleted, and the repository deleted.
 */
const safeguarding = composeSafeguards(shell, chrome, security, {
  currentTab: () => currentTab(),
  switchTab: tab => switchTab(tab),
  pickRepository: (target, options) => pickRepository(target, options),
  invalidatePosture: () => invalidatePosture(),
  refreshRepository: () => { repository.header.refresh().catch(() => {}); },
  reloadTree: () => reloadTree(),
  loadRepos: reset => loadRepos(reset)
});
const { fileIndex } = safeguarding;
const safeguards = safeguarding.screen;
function clearGovernanceState() { security.governance.clear(); }
function loadGovernanceTwin(force = false) { return security.governance.load(force); }
function loadExposure(options) { return security.loadExposure(options); }
function clearExposureState() { security.exposure.clear(); }
function isProtectedPath(p) { return security.safety.isProtected(p); }
function refreshSafety() { return security.safety.refresh(); }
function setSafety(patch) { return security.safety.set(patch); }
function toggleProtect(p) { return security.safety.toggleProtect(p); }
function dlFile(name, text, type) { security.download(name, text, type); }
function clearAuditState() { security.audit.clear(); }
function rereadAudit() { security.audit.reread(); }
function paintAudit() { security.audit.paint(); }
function runAudit() { return security.audit.run(); }
function clearSiteScanState() { security.siteCheck.clear(); }
function showSiteScan() { security.siteCheck.show(); }
function findingsOffered() { return security.findings.offered(); }
function showFindings(filters) { security.findings.show(filters); }
function snapshotFlow() { return safeguarding.snapshotRecovery.snapshot(); }
function recoveryFlow() { return safeguarding.snapshotRecovery.recover(); }
function exportActivityFlow() { return safeguarding.exports.activity(); }
function securityScanFlow() { return safeguarding.securityScan.scan(); }
function openSafeguards() { safeguarding.open(); }
function renderSafeguards(options) { return safeguarding.render(options); }
function moveFolderFlow(dirPath) { return safeguarding.folderFlows.move(dirPath); }
function deleteFolderFlow(dirPath) { return safeguarding.folderFlows.remove(dirPath); }
function deleteRepoFlow() { return safeguarding.repositoryDeletion.remove(); }

/* ---------------- editor ---------------- */

function ensureCM() {
  if (state.cm) return state.cm;
  state.cm = CodeMirror($('#editorHost'), {
    value: '', lineNumbers: true, theme: state.settings.editorTheme,
    lineWrapping: !!state.settings.wrap, viewportMargin: 50,
    readOnly: visitingRepository()
  });
  /*
   * On a phone the editor runs down behind the bottom navigation until the
   * page is scrolled to its end, and CodeMirror only knows its own box: a
   * cursor moved to the last line, a search hit or a jump to a line landed
   * under the navigation, where it could not be seen or tapped. After any
   * cursor move, a cursor that sits under the navigation is scrolled clear
   * of it, inside the editor.
   */
  state.cm.on('cursorActivity', cm => requestAnimationFrame(() => keepCursorClearOfNav(cm)));
  state.cm.on('change', () => {
    if (state.file && !state.file.binary && !state.file._loading) {
      pageStore.mutate('file', file => { file.dirty = true; });
      $('#commitFileBtn').disabled = false;
      $('#stageFileBtn').disabled = false;
      $('#diffBtn').disabled = false;
      saveDraft();
    }
  });
  // A restored route can open its file while the view transition still hides
  // the workspace. Refresh when its host actually acquires a laid-out size;
  // a fixed 30 ms delay can leave CodeMirror blank in WebKit after reload.
  const editor = state.cm;
  let measuredWidth = 0, measuredHeight = 0, refreshFrame = 0;
  const editorSize = new ResizeObserver(entries => {
    const { width, height } = entries[0].contentRect;
    if (width === measuredWidth && height === measuredHeight) return;
    measuredWidth = width; measuredHeight = height;
    cancelAnimationFrame(refreshFrame);
    if (width > 0 && height > 0) refreshFrame = requestAnimationFrame(() => editor.refresh());
  });
  editorSize.observe($('#editorHost'));
  return state.cm;
}

function keepCursorClearOfNav(cm) {
  const nav = $('#bottomNav');
  /* offsetParent is always null for a fixed element; a laid-out box is the test. */
  if (!nav || !nav.getClientRects().length) return;
  const limit = nav.getBoundingClientRect().top - 12;
  const cursor = cm.cursorCoords(null, 'window');
  if (cursor.bottom <= limit) return;
  const info = cm.getScrollInfo();
  cm.scrollTo(null, Math.min(info.height - info.clientHeight, info.top + (cursor.bottom - limit)));
}

/*
 * A file opened in the editor, previewed, offered as a download, or closed
 * (features/workbench/file-opener.ts): each open in its own turn, so a file
 * answered after another was opened changes nothing, and the file asked for
 * is the file open from the moment it is asked for.
 */
const fileOpener = createFileOpener({
  api: path => api(path),
  work: () => state.work,
  editor: () => ensureCM(),
  mode: path => (CodeMirror.findModeByFileName ? CodeMirror.findModeByFileName(path) : null),
  decode: base64 => b64ToUtf8(base64),
  size: bytes => fmtSize(bytes),
  file: { set: file => { flushDraft(); state.file = file; }, mutate: change => pageStore.mutate('file', change) },
  ui: {
    shell: (path, markdown) => {
      $('#editorEmpty').hidden = true;
      $('#editorShell').hidden = false;
      $('#filePath').textContent = path;
      $('#fileSize').textContent = '';
      $('#binaryPreview').hidden = true;
      $('#diffBtn').disabled = true;
      $('#mdPreviewBtn').hidden = !markdown;
      editorViews.reset();
    },
    closed: () => { $('#editorShell').hidden = true; $('#editorEmpty').hidden = false; },
    size: text => { $('#fileSize').textContent = text; },
    preview: html => {
      $('#editorHost').style.display = 'none';
      const preview = $('#binaryPreview');
      preview.hidden = false;
      preview.innerHTML = html;
    },
    commitable: on => { $('#commitFileBtn').disabled = !on; $('#stageFileBtn').disabled = !on; }
  },
  closeFind: () => closeFindPanel(),
  removeDraftBar: () => removeDraftBar(),
  showEditor: () => switchTab('editor'),
  remember: path => rememberRecent(path),
  saveRoute: () => saveRoute(),
  offerDraft: (path, text) => offerDraft(path, text),
  takeFind: () => { const words = state.pendingFind; state.pendingFind = null; return words || null; },
  openFind: words => openFindPanel(words),
  toast: (message, kind) => toast(message, kind),
  later: (run, ms) => setTimeout(run, ms)
});
function openFile(p) { return fileOpener.open(p); }
function closeFile() { fileOpener.close(); }

/*
 * Markdown a provider sends -- a pull request's description, an issue, a
 * comment, release notes -- rendered the way the file preview renders it:
 * parsed by marked, then sanitised by DOMPurify with forms, frames and
 * embeds forbidden. Links open in a new tab without an opener. Both libraries
 * are imported by this module, so no page draws Markdown without them.
 */
const MD_SANITIZE = Object.freeze({ USE_PROFILES: { html: true }, FORBID_TAGS: ['form', 'iframe', 'object', 'embed', 'style'], FORBID_ATTR: ['srcdoc', 'style'] });
function renderMarkdownInto(el, source) {
  el.classList.add('md-body');
  const text = String(source || '');
  el.innerHTML = DOMPurify.sanitize(marked.parse(text), MD_SANITIZE);
  el.querySelectorAll('a[href]').forEach(a => { a.target = '_blank'; a.rel = 'noopener noreferrer nofollow'; });
}
/*
 * The views of the file open -- the editor, a Markdown file's preview, the
 * diff of unsaved edits -- one shown at a time (features/workbench/editor-views.ts).
 */
const editorViews = createEditorViews({
  document,
  elements: () => ({ host: $('#editorHost'), preview: $('#mdPreview'), previewButton: $('#mdPreviewBtn'), diff: $('#editDiff'), diffBody: $('#editDiffBody'), diffButton: $('#diffBtn') }),
  original: () => (state.file && state.file.original) || '',
  text: () => state.cm.getValue(),
  /* The same rules as provider text: a file's <style> or inline style would restyle the workbench around it. */
  markdown: (host, source) => {
    host.innerHTML = DOMPurify.sanitize(marked.parse(source), MD_SANITIZE);
    host.querySelectorAll('a[href]').forEach(a => { a.target = '_blank'; a.rel = 'noopener noreferrer nofollow'; });
  },
  refresh: () => setTimeout(() => state.cm && state.cm.refresh(), 30)
});
$('#mdPreviewBtn').addEventListener('click', () => editorViews.togglePreview());
$('#diffBtn').addEventListener('click', () => editorViews.toggleDiff());

/*
 * A file's own actions in the editor (features/workbench/file-actions.ts):
 * each belongs to the file it was asked for, and a commit marks committed
 * only what it sent, so an edit made while it is out stays an edit.
 */
const fileActions = createFileActions({
  api: (path, options) => api(path, options),
  work: () => state.work,
  epoch: () => state.uiEpoch,
  file: () => state.file,
  mutateFile: change => pageStore.mutate('file', change),
  text: () => state.cm.getValue(),
  modal: request => modal(request),
  modalOwner: () => modalOwner(),
  modalBody: html => { $('#modalBody').innerHTML = html; },
  value: selector => { const input = $(selector); return input ? input.value : null; },
  checked: selector => { const box = $(selector); return Boolean(box && box.checked); },
  protectedBranch: name => branchProtected(name),
  guardedWrite: body => guardedWrite(body),
  headSha: () => currentHeadSha(),
  rememberHead: commit => rememberHead(commit),
  refreshMetadata: () => refreshRepoMetadata(),
  refreshRate: () => refreshRate(),
  drafts: {
    clear: path => dropDraft(path),
    keep: (path, text) => drafts.keep(path, text),
    removeBar: () => removeDraftBar()
  },
  commitable: on => { $('#commitFileBtn').disabled = !on; $('#stageFileBtn').disabled = !on; },
  safePassage: (error, change) => takeSafePassage(error, change),
  queueCommit: (op, error) => queueCommit(op, error),
  presentError: error => presentError(error),
  stage: op => addStaged(op),
  openStage: () => openStagePanel(),
  closeDrawer: () => closeDrawer(),
  closeFile: () => closeFile(),
  openFile: path => openFile(path),
  reloadTree: () => { state.fileIndex = null; loadTree('', $('#tree'), true); },
  timeAgo: at => timeAgo(at),
  toast: (message, kind) => toast(message, kind)
});
$('#commitFileBtn').addEventListener('click', () => fileActions.commit());
$('#stageFileBtn').addEventListener('click', () => fileActions.stage());
$('#deleteFileBtn').addEventListener('click', () => fileActions.remove());
$('#renameFileBtn').addEventListener('click', () => fileActions.rename());
$('#fileHistoryBtn').addEventListener('click', () => fileActions.history());
$('#newFileBtn').addEventListener('click', () => fileActions.create());

/* ================= STAGED CHANGES ================= */
/*
 * The staged changes, their panel and their reviewed commit
 * (features/workbench/staged-changes.ts): what is committed is what was
 * reviewed, and once the provider has taken it, it is said and no longer
 * staged, whatever changed while it was out.
 */
const stagedChanges = createStagedChanges({
  api: (path, options) => api(path, options),
  work: () => state.work,
  epoch: () => state.uiEpoch,
  identity: () => state.me,
  staged: () => state.staged,
  setStaged: changes => { state.staged = changes; },
  mutateStaged: change => pageStore.mutate('staged', change),
  headSha: () => currentHeadSha(),
  rememberHead: (commit, branch) => rememberHead(commit, branch),
  decode: base64 => b64ToUtf8(base64),
  modal: request => modal(request),
  ensureCsrf: () => ensureCsrfToken(),
  queueCommit: (op, error) => queueCommit(op, error),
  presentError: error => presentError(error),
  toast: (message, kind) => toast(message, kind),
  reloadTree: () => { state.fileIndex = null; loadTree('', $('#tree'), true); },
  refreshRate: () => refreshRate(),
  productName: NV_PRODUCT_NAME,
  closeIcon: META_ICON.close,
  ui: {
    count: n => { $('#stagedCount').hidden = !n; $('#stagedCount').textContent = n; },
    list: () => $('#stageList'),
    row: () => document.createElement('div'),
    message: () => $('#stageMsg').value,
    clearMessage: () => { $('#stageMsg').value = ''; },
    busy: on => {
      const button = $('#stageCommitBtn');
      button.disabled = on;
      button.textContent = on ? 'Preparing review…' : 'Review staged changes';
    },
    isOpen: () => overlayOpen($('#stageScrim')),
    open: () => openOverlay($('#stageScrim')),
    close: () => closeOverlay($('#stageScrim')),
    active: () => document.activeElement,
    /* Focus is given back only from within the panel, and never into a dialog: one closing is inert, one open holds the focus. */
    returnable: element => Boolean(element),
    holdsFocus: () => $('#stageScrim').contains(document.activeElement),
    /* On nothing, the page's body, or the dialog just dismissed. */
    lost: () => !document.activeElement || document.activeElement === document.body || $('#scrim').contains(document.activeElement),
    commitButton: () => $('#stageCommitBtn'),
    closeButton: () => $('#stageClose')
  }
});
function addStaged(op) { stagedChanges.add(op); }
function renderStagedCount() { stagedChanges.count(); }
function openStagePanel() { stagedChanges.open(); }
function closeStagePanel() { stagedChanges.close(); }
$('#stagedBtn').addEventListener('click', () => openStagePanel());
$('#stageClose').addEventListener('click', () => closeStagePanel());
$('#stageScrim').addEventListener('click', e => { if (e.target === $('#stageScrim')) closeStagePanel(); });
$('#stageCommitBtn').addEventListener('click', () => stagedChanges.commit());

/* ================= NAVIGATION (adaptive) ================= */
/*
 * The Neural module is 60 KB, so it loads the first time its section is shown,
 * not on every visit. It is its own chunk of the build, which the service
 * worker precaches, so that first showing is instant and works offline too.
 */
const neuralView = createLazyView({
  load: () => import('../features/neural/neural-map.ts').then(module => module.createNeuralMap({
    state, api, toast, exposureRuleLabel, dispositionWords: EXPOSURE_DISPOSITION_WORDS, modal, securityScanFlow,
    exportActivityFlow, openFile, switchTab, recoveryFlow, openSafeguards, setSafety, stepUpApi,
    dlFile, currentTab, purgeLocalData
  })),
  wanted: () => currentTab() === 'neural',
  failed: () => toast('Neural module could not load', 'err')
});
/* The current section is said, not only drawn: the tab and the phone's bar each carry it. */
function markCurrent(elements, current) {
  elements.forEach(element => {
    element.classList.toggle('active', current(element));
    if (current(element)) element.setAttribute('aria-current', 'page');
    else element.removeAttribute('aria-current');
  });
}
/*
 * The workbench's sections (features/workbench/sections.ts): which is shown,
 * choosing another, each section's own place in a long list for its
 * repository and branch -- on a phone the document scrolls, not the pane --
 * and what each section does as it is shown or as another is.
 */
const sections = createSections({
  sections: () => $$('.tab').map(tab => ({ name: tab.dataset.tab, feature: tab.dataset.feature })),
  marked: () => { const tab = $('.tab.active'); return tab ? tab.dataset.tab : null; },
  visiting: () => visitingRepository(),
  visitorOnly: VISITOR_TABS,
  allowed: feature => runCapabilityAction(feature, () => {}),
  place: () => (state.work ? `${state.work.owner}/${state.work.repo}@${state.work.branch}` : ''),
  scroller: () => document.scrollingElement,
  ui: {
    show: name => {
      markCurrent($$('.tab'), tab => tab.dataset.tab === name);
      $$('.tabpane').forEach(pane => pane.classList.toggle('active', pane.id === 'tab-' + name));
    },
    settle: name => {
      /*
       * The pane knows which section it holds, so chrome that belongs to some
       * sections and not others -- the repository trust bar is the
       * workbench's, and the Neural view carries the same reading in its own
       * header -- is decided by the stylesheet. The rail is repainted here
       * rather than by a press, so a section reached from the palette marks
       * it exactly as a press does.
       */
      const pane = $('.main-pane');
      if (pane) pane.dataset.tab = name;
      paintRail('work');
      markCurrent($$('#bottomNav button'), button => button.dataset.nav === name);
    }
  },
  effects: [
    { name: 'commits', shown: () => { if (!$('#commitList').children.length) commitList.load(true); } },
    { name: 'pulls', shown: () => { if (!$('#prList').children.length) loadPRs(); else pullGate.refresh(); } },
    { name: 'issues', shown: () => { if (!$('#issueList').children.length) loadIssues(); } },
    { name: 'releases', shown: () => { if (!$('#releaseList').children.length) loadReleases(); } },
    { name: 'actions', shown: () => { if (!$('#actionsList').children.length) loadActions(); } },
    { name: 'governance', shown: () => loadGovernanceTwin() },
    { name: 'exposure', shown: () => loadExposure(), left: () => security.exposure.stopPoll() },
    { name: 'audit', shown: () => paintAudit() },
    { name: 'safeguards', shown: () => renderSafeguards() },
    { name: 'neural', shown: () => neuralView.show(), left: () => { const view = neuralView.loaded(); if (view) view.deactivate(); } },
    { name: 'editor', shown: () => { if (state.cm) setTimeout(() => state.cm.refresh(), 30); } }
  ],
  saveRoute: push => saveRoute(push)
});
function currentTab() { return sections.current(); }
function switchTab(name) { sections.choose(name); }
$$('.tab').forEach(t => t.addEventListener('click', () => switchTab(t.dataset.tab)));

/*
 * The layers over the workbench (features/workbench/workbench-layers.ts): the
 * sheet of more actions, and on a phone the file drawer. Each takes focus as
 * it opens, keeps Tab inside while open, and gives focus back to what opened
 * it as it closes.
 */
const shown = element => Boolean(element) && !element.hidden && !element.disabled && element.getClientRects().length > 0;
const focusWithin = layer => ({
  active: () => document.activeElement,
  strayed: active => !active || active === document.body || layer().contains(active),
  returnable: element => Boolean(element) && typeof element.focus === 'function'
});
const sheet = createLayer({
  applies: () => true,
  ui: {
    isOpen: () => overlayOpen($('#sheetScrim')),
    open: () => openOverlay($('#sheetScrim')),
    close: () => closeOverlay($('#sheetScrim')),
    first: () => $$('#sheet .sheet-item').find(shown) || $('#sheetClose'),
    stops: () => $$('#sheet button').filter(shown),
    ...focusWithin(() => $('#sheetScrim'))
  }
});
const drawer = createLayer({
  applies: () => isMobile(),
  ui: {
    isOpen: () => $('#side').classList.contains('open'),
    open: () => { $('#side').classList.add('open'); openOverlay($('#sideScrim')); },
    close: () => { $('#side').classList.remove('open'); closeOverlay($('#sideScrim')); },
    first: () => $('#side'),
    stops: () => $$('#side button, #side input, #side [tabindex="0"]').filter(shown),
    ...focusWithin(() => $('#side'))
  }
});
function openDrawer() { drawer.open(); }
function closeDrawer() { drawer.close(); }
function openSheet() { sheet.open(); }
function closeSheet() { sheet.close(); }
$('#bottomNav').addEventListener('click', e => {
  const btn = e.target.closest('button');
  if (!btn) return;
  const nav = btn.dataset.nav;
  if (nav === 'files') return openDrawer();
  if (nav === 'more') return openSheet();
  switchTab(nav);
});
$('#sideScrim').addEventListener('click', closeDrawer);

$('#sheetScrim').addEventListener('click', e => { if (e.target === $('#sheetScrim')) closeSheet(); });
$('#sheetClose') && $('#sheetClose').addEventListener('click', closeSheet);
$('#sheet').addEventListener('click', e => {
  const item = e.target.closest('.sheet-item');
  if (!item) return;
  runCapabilityAction(item.dataset.feature, () => {
    closeSheet();
    const act = item.dataset.act;
    if (['pulls', 'issues', 'releases', 'compare', 'actions', 'neural', 'governance', 'exposure', 'audit', 'safeguards'].includes(act)) switchTab(act);
    else if (act === 'site') showSiteScan();
    else if (act === 'palette') openPalette();
    else if (act === 'zip') downloadZip();
    else if (act === 'branches') openBranchManager();
    else if (act === 'delrepo') deleteRepoFlow();
    else if (act === 'theme') toggleTheme();
    else if (act === 'settings') openSettings();
  });
});

/* ================= COMMAND PALETTE ================= */
/*
 * The palette's own commands (features/workbench/palette-commands.ts): every
 * destination and the actions a reader can name, each with the capability
 * that gates it.
 */
const COMMANDS = paletteCommands({
  press: selector => $(selector).click(),
  switchTab: tab => switchTab(tab),
  openStagePanel: () => openStagePanel(),
  downloadZip: () => downloadZip(),
  openSettings: () => openSettings(),
  openSafeguards: () => openSafeguards(),
  snapshotFlow: () => snapshotFlow(),
  securityScanFlow: () => securityScanFlow(),
  exportActivityFlow: () => exportActivityFlow(),
  toggleTheme: () => toggleTheme(),
  openBranchManager: () => openBranchManager(),
  toggleStar: () => toggleStar(),
  openTimeMachine: () => openTimeMachine(),
  deleteRepoFlow: () => deleteRepoFlow()
});
/*
 * The command palette (features/workbench/command-palette.ts): the commands
 * above, the repository's files and the files opened lately, chosen by keys
 * or a press, and focus given back to what held it when it first opened.
 */
const palette = createCommandPalette({
  commands: () => COMMANDS,
  withheld: feature => CapabilityUI.withheld(feature),
  files: () => state.fileIndex,
  loadFiles: () => fileIndex.load(),
  recents: () => getRecents(),
  openFile: path => openFile(path),
  runCapability: (feature, run) => runCapabilityAction(feature, run),
  onWorkbench: () => pages.current() === 'work',
  later: (run, ms) => setTimeout(run, ms),
  ui: {
    isOpen: () => overlayOpen($('#paletteScrim')),
    open: () => openOverlay($('#paletteScrim')),
    close: () => closeOverlay($('#paletteScrim')),
    anchor: from => anchorOverlayOrigin($('#palette'), from),
    input: () => $('#paletteInput'),
    list: () => $('#paletteList'),
    row: () => document.createElement('div'),
    selected: () => $$('#paletteList .pal-item'),
    applyCapabilities: host => CapabilityUI.apply(host),
    active: () => document.activeElement,
    strayed: active => !active || active === document.body || $('#paletteScrim').contains(active),
    returnable: element => Boolean(element) && typeof element.focus === 'function'
  }
});
function openPalette() { return palette.open(); }
function closePalette() { palette.close(); }
$('#paletteBtn').addEventListener('click', () => openPalette());
$('#paletteScrim').addEventListener('click', e => { if (e.target === $('#paletteScrim')) closePalette(); });
$('#reposSummaryToggle').addEventListener('click', () => {
  const expanded = $('#reposSummaryToggle').getAttribute('aria-expanded') !== 'true';
  $('#reposSummaryToggle').setAttribute('aria-expanded', String(expanded));
  $('#reposPulse').dataset.expanded = String(expanded);
});
$('#reposRefreshBtn').addEventListener('click', () => loadRepos(true));

/*
 * The rail is chrome around the screens, so it follows them rather than each
 * screen carrying a copy. It appears once a session is authenticated and marks
 * the screen in view as current, which is what a reader navigating by landmark
 * relies on to know where they are.
 */
function paintRail(name) { rail.paint(name); }
function closeNavMenu() { rail.closeMenu(); }
/*
 * Neural and the workbench are views of an open repository rather than places
 * of their own, so the rail offers them as destinations and refuses when there
 * is no repository to show, instead of opening an empty one.
 */
$$('.nv-rail-item').forEach(item => item.addEventListener('click', () => {
  const target = item.dataset.rail;
  closeNavMenu();
  if (target === 'overview') return showOverview();
  if (target === 'repos') return showPage('repos');
  if (target === 'findings') return showFindings();
  if (target === 'site') return siteCheck.openFromRail();
  /* A repository still opening is the one the tool is for: it lands there once it answers. */
  if (!state.work && state.opening) {
    const opening = repository.opener.generation();
    return state.opening.then(() => {
      if (opening !== repository.opener.generation() || !state.work) return;
      if (isRepositoryTool(target)) switchTab(target);
    });
  }
  if (!state.work) return pickTool(target) ? pickRepository(target) : toast('Open a repository first.', 'err');
  /* Governance and Safeguards belong to a repository's collaborators: with somebody else's open, they ask which of yours. */
  if (visitingRepository() && VISITOR_TABS.has(target)) return pickRepository(target, { own: true });
  showPage('work');
  if (isRepositoryTool(target)) switchTab(target);
  else paintRail('work');
}));
$('#paletteInput').addEventListener('input', e => palette.render(e.target.value));
/* The arrow keys and Enter are the palette's; Escape is the page's, below, which closes the top layer and nothing beneath it. */
$('#paletteInput').addEventListener('keydown', e => { if (palette.key(e.key)) e.preventDefault(); });

/*
 * The page's own keys (features/workbench/workbench-layers.ts): Ctrl+K, Ctrl+F
 * and Ctrl+S where they apply, Tab kept inside an open dialog or layer, and
 * Escape, which closes the top layer -- the dialog, drawn above every layer,
 * first -- and nothing beneath it.
 */
const pageKeys = createPageKeys({
  screen: () => pages.current(),
  dialog: {
    isOpen: () => overlayOpen($('#scrim')),
    tab: shift => keepTab($$('#modal button:not([disabled]), #modal input:not([disabled]), #modal textarea:not([disabled]), #modal select:not([disabled]), #modal [tabindex]:not([tabindex="-1"])')
      .filter(element => !element.hidden && element.offsetParent !== null), document.activeElement, shift),
    close: () => closeModal(false)
  },
  layers: [
    { isOpen: () => overlayOpen($('#paletteScrim')), close: () => closePalette() },
    { isOpen: () => overlayOpen($('#stageScrim')), close: () => closeStagePanel() },
    { isOpen: () => timeMachine.isOpen(), close: () => timeMachine.close(), tab: shift => timeMachineLayer.tab(shift) },
    sheet,
    drawer
  ],
  last: () => closeDrawer(),
  toRepositories: () => showPage('repos'),
  openPalette: () => openPalette(),
  editing: () => Boolean(state.file) && !state.file.binary,
  editorShown: () => currentTab() === 'editor',
  find: () => openFindPanel(),
  stage: () => { if (!$('#stageFileBtn').disabled) $('#stageFileBtn').click(); }
});
document.addEventListener('keydown', e => { if (pageKeys.press(e)) e.preventDefault(); });

/* ================= UPLOAD ================= */
/* The drop zone (features/workbench/upload-panel.ts): files dropped or chosen, a folder dropped read whole. */
createUploadDrop({
  zone: $('#dropzone'),
  picker: $('#filePicker'),
  files: files => zipIntake.pick(files),
  folders: entries => walkDropped(entries).then(found => queueEntries(found))
});
/*
 * How the next files are sent -- a commit for each or one for all, by Git, Git
 * LFS or by size -- and the route each queued file is labelled with, read
 * again when the deployment's limits arrive (features/workbench/upload-choices.ts).
 */
const uploadChoices = createUploadChoices({
  paint: (control, value) => selectSegment(control === 'mode' ? '#uploadMode' : '#uploadTransport', button => button.dataset.v === value),
  limits: () => state.runtime,
  provider: () => state.me && state.me.provider,
  queued: () => $$('#uploadQueue .uq-strategy')
});
/* The repository's folders as a selection reads them, for the comparison before a file is sent. */
const folderIndex = createFolderIndex((settings, dir) =>
  api(`/api/repo/${settings.owner}/${settings.repo}/tree?ref=${encodeURIComponent(settings.branch)}&path=${encodeURIComponent(dir)}`));
$('#uploadTransport').addEventListener('click', e => {
  const b = e.target.closest('.seg-btn');
  if (!b || b.dataset.capabilityBlocked === 'true') return;
  uploadChoices.chooseTransport(b.dataset.v);
});
$('#uploadMode').addEventListener('click', e => {
  const b = e.target.closest('.seg-btn'); if (!b) return;
  uploadChoices.chooseMode(b.dataset.v);
});
$('#folderPickBtn').addEventListener('click', () => $('#folderPicker').click());
$('#folderPicker').addEventListener('change', e => {
  const entries = [...e.target.files].map(f => ({ file: f, rel: f.webkitRelativePath || f.name }));
  queueEntries(entries);
  e.target.value = '';
});
/*
 * A zip given to the upload, and the folders dropped on it
 * (features/workbench/zip-intake.ts): the archive read and checked whole
 * before anything in it is queued, each entry inflated within the size it
 * declares; a zip chosen alone asks whether to extract it or push it whole.
 */
const zipIntake = createZipIntake({
  ask: request => modal(request),
  extract: () => Boolean($('#zipExtract') && $('#zipExtract').checked),
  inflate: window.DecompressionStream ? bytes => new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw')) : null,
  fileOf: (data, name) => new File([data], name),
  queue: entries => queueEntries(entries),
  batch: {
    chosen: () => uploadChoices.mode() === 'batch',
    choose: () => uploadChoices.chooseMode('batch')
  },
  toast: (message, kind) => toast(message, kind),
  size: bytes => fmtSize(bytes),
  escape: text => esc(text)
});
$('#zipUploadBtn').addEventListener('click', () => $('#zipPicker').click());
$('#zipPicker').addEventListener('change', e => { if (e.target.files[0]) zipIntake.take(e.target.files[0]); e.target.value = ''; });
/*
 * The upload queue (features/workbench/upload-queue.ts): a selection's files
 * given where they land and how they travel, sent one at a time once the
 * selections before it have been, and what did not land offered again.
 */
const uploadQueue = createUploadQueue({
  ask: request => modal(request),
  strip: () => Boolean($('#stripTop') && $('#stripTop').checked),
  placing: () => uploadPlacing(),
  send: (file, rel, settings) => uploadOne(file, rel, settings),
  fresh: () => folderIndex.clear(),
  settled: () => batchCommit.paint(),
  discard: item => item.remove(),
  toast: (message, kind) => toast(message, kind),
  escape: text => esc(text)
});
function queueEntries(entries) { return uploadQueue.queue(entries); }
/* The form, the repository and the reader as they stand as a selection is queued: where its files land and how they travel. */
function uploadPlacing() {
  const place = placingFor({ folder: $('#uploadDir').value, message: $('#uploadMsg').value, transport: uploadChoices.transport(), mode: uploadChoices.mode() },
    state.work, state.me, NV_PRODUCT_NAME);
  return (file, rel) => place(file.name, rel);
}
function uploadContextMatches(settings) { return atPlace(settings, state.work, state.me); }
/*
 * One file's upload (features/workbench/file-upload.ts): its card, the checks
 * before it is sent, the comparison with the repository's copy, the hand-off
 * to the batch, and the request that carries it.
 */
const fileUpload = createFileUpload({
  card: (file, settings) => uploadCards.card(file, settings),
  here: settings => uploadContextMatches(settings),
  limits: { known: () => runtimeLimitsKnown(), load: () => loadRuntimeConfig(), maxMb: () => state.runtime.uploadMaxMb },
  plan: (size, transport) => uploadChoices.plan(size, transport),
  index: (settings, dir) => folderIndex.get(settings, dir),
  blobSha: file => file.arrayBuffer().then(gitBlobSha),
  batch: (file, targetPath, place, card) => batchCommit.add({ file, targetPath, place, card }),
  csrf: () => ensureCsrfToken(),
  head: branch => currentHeadSha(branch),
  request: () => new XMLHttpRequest(),
  landed: (settings, commit) => {
    rememberHead(commit, settings.branch);
    state.fileIndex = null;
    loadTree('', $('#tree'), true);
    refreshRate();
  },
  toast: (message, kind) => toast(message, kind),
  retry: (file, rel, settings, card) => uploadCards.retry(file, rel, settings, card)
});
function uploadOne(file, rel, settings) { return fileUpload.send(file, rel, settings); }
/*
 * A queued file's card, at the top of the queue: its path, size and route,
 * its bar, its verdict and its words; a failed one's Retry, named for its
 * file, keeps the focus on its card until the file is sent again
 * (features/workbench/upload-panel.ts).
 */
const uploadCards = createUploadCards({
  document,
  queue: () => $('#uploadQueue'),
  size: bytes => fmtSize(bytes),
  route: (size, transport) => uploadChoices.label(size, transport),
  again: entry => uploadQueue.retry(entry)
});

/* ================= COMMITS ================= */
/*
 * The commits of the branch open, a page at a time, each one's diff under it
 * with the time machine's actions (features/workbench/commit-list.ts), and
 * the changed files of a commit, a pull request or a comparison
 * (components/diff-view.ts).
 */
const commitList = createCommitList({
  document,
  host: () => $('#commitList'),
  more: () => $('#moreCommitsBtn'),
  place: () => (state.work && state.work.repo ? { owner: state.work.owner, repo: state.work.repo, branch: state.work.branch } : null),
  commits: (place, page) => api(`/api/repo/${place.owner}/${place.repo}/commits?ref=${encodeURIComponent(place.branch)}&page=${page}`),
  commit: (place, sha) => api(`/api/repo/${place.owner}/${place.repo}/commit/${sha}`),
  ago: date => timeAgo(date),
  selected: () => String(window.getSelection && window.getSelection()),
  toast: (message, kind) => toast(message, kind),
  travel: {
    offered: () => !state.caps || !!state.caps.tm,
    guarded: () => branchProtected(state.work.branch),
    run: (action, sha, message) => historyAction(action, sha, message)
  }
});
$('#moreCommitsBtn').addEventListener('click', () => { commitList.more(); });
function renderDiffFiles(host, files) { drawDiffFiles(document, host, files); }

/* ================= PULL REQUESTS ================= */
$('#prState').addEventListener('click', e => {
  const b = e.target.closest('.seg-btn'); if (!b) return;
  selectSegment('#prState', x => x === b);
  state.prState = b.dataset.v;
  loadPRs();
});
/*
 * A detail opens directly under the row it belongs to, rather than after the
 * whole list. A reload parks it back after the list first, so clearing the
 * list never takes the detail's element with it. (The issues' list; the pull
 * requests' does the same in its module.)
 */
/*
 * The pull requests of the repository open, in the state chosen, each row's
 * head a button opening its detail under it (features/workbench/pull-list.ts).
 */
/*
 * A detail opened under its row brought into view, its head where the reader
 * can see it once the scrolling stops (components/reveal.ts).
 */
const revealDetail = createReveal({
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
  scrolls: el => /^(auto|scroll)$/.test(getComputedStyle(el).overflowY)
});
const pullList = createPullList({
  document,
  host: () => $('#prList'),
  box: () => $('#prDetail'),
  place: () => (state.work && state.work.repo ? { owner: state.work.owner, repo: state.work.repo, state: state.prState } : null),
  pulls: place => apiCached(`/api/repo/${place.owner}/${place.repo}/pulls?state=${place.state}`),
  pull: (place, number) => api(`/api/repo/${place.owner}/${place.repo}/pulls/${number}`),
  draw: (box, pull, number) => pullDetail.draw(box, pull, number),
  reveal: box => revealDetail(box),
  pending: () => state.pendingPull,
  forget: () => { state.pendingPull = null; },
  emptyIcon: EMPTY_ICON.pulls,
  ago: date => timeAgo(date),
  toast: (message, kind) => toast(message, kind)
});
function loadPRs() { return pullList.load(); }
/*
 * The audit gate on a pull request: what your latest audit of its head says
 * about merging it, after the team's decisions, and what the repository's
 * active policies will do with that when Merge is pressed. The same facts
 * travel inside the merge itself, where the policy is applied; this only
 * shows them first, so a refusal is never the first the reader hears of it.
 */
const pullGate = createPullGate({
  offered: () => CapabilityUI.decision('code-audit').status === 'Supported',
  where: () => wPath(),
  read: (where, number) => api(`/api/repo/${where}/code-audit/gate?pull=${encodeURIComponent(number)}`),
  draw: (host, p, answer) => renderPullGate(document, host, p, answer, {
    ago: date => timeAgo(date),
    moment: date => auditMoment(date),
    branchKnown: name => [...$('#branchSelect').options].some(option => option.value === name),
    audit: head => {
      $('#branchSelect').value = head;
      $('#branchSelect').dispatchEvent(new Event('change'));
      switchTab('audit');
      runAudit();
    }
  })
});
/* A pull request's detail as the list opens it, its actions, and a pull request opened (features/workbench/pull-detail.ts). */
const pullDetail = createPullDetail({
  document,
  where: () => wPath(),
  scope: () => ({ owner: state.work.owner, repo: state.work.repo }),
  branch: () => state.work.branch,
  branches: () => ({ names: state.work.branches.map(b => b.name), head: state.work.branch, base: state.work.default_branch }),
  api: (path, options) => api(path, options),
  stepUp: (action, scope, path, options, label) => stepUpApi(action, scope, path, options, label),
  confirm: request => modal(request),
  field: id => document.getElementById(id),
  toast: (message, kind) => toast(message, kind),
  markdown: (el, text) => renderMarkdownInto(el, text),
  files: (host, files) => renderDiffFiles(host, files),
  gate: (p, box) => pullGate.paint(p, box),
  close: () => pullList.close(),
  reload: () => loadPRs(),
  merged: (sha, branch) => rememberHead(sha, branch),
  refresh: () => refreshRepoMetadata(),
  ago: date => timeAgo(date),
  closeIcon: META_ICON.close,
  applyCapabilities: root => CapabilityUI.apply(root)
});
$('#newPrBtn').addEventListener('click', () => pullDetail.create());

/* ================= ISSUES ================= */
$('#issueState').addEventListener('click', e => {
  const b = e.target.closest('.seg-btn'); if (!b) return;
  selectSegment('#issueState', x => x === b);
  state.issueState = b.dataset.v;
  loadIssues();
});
/*
 * The issues of the repository open, in the state chosen, each row's head a
 * button opening its detail under it (features/workbench/issue-list.ts).
 */
const issueList = createIssueList({
  document,
  host: () => $('#issueList'),
  box: () => $('#issueDetail'),
  place: () => (state.work ? { owner: state.work.owner, repo: state.work.repo, state: state.issueState } : null),
  issues: place => apiCached(`/api/repo/${place.owner}/${place.repo}/issues?state=${place.state}`),
  issue: (place, number) => api(`/api/repo/${place.owner}/${place.repo}/issues/${number}`),
  draw: (box, issue, number) => issueDetail.draw(box, issue, number),
  reveal: box => revealDetail(box),
  emptyIcon: EMPTY_ICON.issues,
  commentsIcon: META_ICON.comments,
  ago: date => timeAgo(date),
  toast: (message, kind) => toast(message, kind)
});
function loadIssues() { return issueList.load(); }
/* An issue's detail as the list opens it, its actions, and an issue opened (features/workbench/issue-detail.ts). */
const issueDetail = createIssueDetail({
  document,
  where: () => wPath(),
  api: (path, options) => api(path, options),
  confirm: request => modal(request),
  field: id => document.getElementById(id),
  toast: (message, kind) => toast(message, kind),
  markdown: (el, text) => renderMarkdownInto(el, text),
  ago: date => timeAgo(date),
  close: () => issueList.close(),
  again: number => issueList.again(number),
  reload: () => loadIssues(),
  closeIcon: META_ICON.close,
  applyCapabilities: root => CapabilityUI.apply(root)
});
$('#newIssueBtn').addEventListener('click', () => issueDetail.create());

/* ================= RELEASES ================= */
/* The releases of the repository open, and a release published (features/workbench/release-list.ts). */
const releaseList = createReleaseList({
  document,
  host: () => $('#releaseList'),
  place: () => (state.work ? { owner: state.work.owner, repo: state.work.repo } : null),
  releases: place => apiCached(`/api/repo/${place.owner}/${place.repo}/releases`),
  branch: () => state.work.branch,
  api: (path, options) => api(path, options),
  confirm: request => modal(request),
  field: id => document.getElementById(id),
  markdown: (el, text) => renderMarkdownInto(el, text),
  ago: date => timeAgo(date),
  emptyIcon: EMPTY_ICON.releases,
  toast: (message, kind) => toast(message, kind)
});
function loadReleases() { return releaseList.load(); }
$('#newReleaseBtn').addEventListener('click', () => releaseList.create());

/* ================= COMPARE ================= */
/* Two branches compared, and a pull request opened from their difference (features/workbench/compare-view.ts). */
const comparison = createComparison({
  host: () => $('#cmpResult'),
  where: () => (state.work && state.work.repo ? wPath() : null),
  sides: () => ({ base: $('#cmpBase').value, head: $('#cmpHead').value }),
  compare: (where, sides) => api(`/api/repo/${where}/compare?base=${encodeURIComponent(sides.base)}&head=${encodeURIComponent(sides.head)}`),
  files: (host, files) => renderDiffFiles(host, files),
  applyCapabilities: host => CapabilityUI.apply(host),
  openPull: sides => {
    switchTab('pulls');
    pullDetail.create({ head: sides.head, base: sides.base });
  }
});
$('#cmpGo').addEventListener('click', () => comparison.run());

/* ================= OFFLINE QUEUE (PWA) ================= */
/*
 * Commits made while offline, kept in this browser until they can be sent
 * (features/workbench/offline-queue.ts; the store, which the account
 * boundary also clears, in features/workbench/commit-queue-store.ts).
 */
const commitQueue = createQueueStore(() => openQueueDatabase(indexedDB));
function isOfflineError(e) { return offlineError(e, navigator.onLine); }
const offlineQueue = createOfflineQueue({
  document,
  store: commitQueue,
  online: () => navigator.onLine,
  frozen: () => !!(state.safety && state.safety.freezeSync),
  now: () => Date.now(),
  api: (path, options) => api(path, options),
  committed: (commit, answer) => {
    if (state.work && state.work.owner === commit.owner && state.work.repo === commit.repo) rememberHead(answer && answer.commit, commit.branch);
  },
  synced: () => {
    if (state.work && state.work.repo) { state.fileIndex = null; loadTree('', $('#tree'), true); }
  },
  toast: (message, kind) => toast(message, kind),
  bar: () => ({ root: $('#netBar'), text: $('#netBarText'), open: $('#queueOpenBtn'), count: $('#queueCount') }),
  modal: options => modal(options),
  modalBody: () => $('#modalBody'),
  closeModal: () => closeModal(false)
});
function queueCommit(op, e) { return offlineQueue.queue(op, e); }
function flushQueue(manual) { return offlineQueue.sync(manual); }
function updateNetBar(mode) { return offlineQueue.paint(mode); }
window.addEventListener('online', () => { updateNetBar(); flushQueue(); });
window.addEventListener('offline', () => updateNetBar());
$('#queueOpenBtn').addEventListener('click', () => offlineQueue.show());

/* ================= VISUAL TIME MACHINE ================= */
/*
 * The Time Machine (features/workbench/time-machine.ts): the branch's last
 * commits on a timeline, each compared with the repository now, a file
 * brought back by its own button; a layer that takes focus, keeps Tab and
 * answers Escape, and closes when the reader leaves the repository.
 */
const timeMachineLayer = createLayer({
  applies: () => true,
  ui: {
    isOpen: () => !$('#tmOverlay').hidden,
    open: () => { $('#tmOverlay').hidden = false; },
    close: () => { $('#tmOverlay').hidden = true; },
    first: () => $('#tmClose'),
    stops: () => $$('#tmOverlay button, #tmOverlay input').filter(shown),
    ...focusWithin(() => $('#tmOverlay'))
  }
});
const timeMachine = createTimeMachine({
  document,
  elements: () => ({
    sub: $('#tmSub'), message: $('#tmMsg'), meta: $('#tmMeta'), range: $('#tmRange'), prev: $('#tmPrev'), next: $('#tmNext'), play: $('#tmPlay'),
    stats: $('#tmStats'), files: $('#tmFiles'), revert: $('#tmRevertBtn'), restore: $('#tmRestoreBtn'), close: $('#tmClose')
  }),
  place: () => (state.work && state.work.repo ? { owner: state.work.owner, repo: state.work.repo, branch: state.work.branch } : null),
  supported: () => !(state.caps && !state.caps.tm),
  api: (path, options) => api(path, options),
  guarded: (body, branch) => guardedWrite(body, branch),
  committed: (commit, branch) => rememberHead(commit, branch),
  reread: () => { state.fileIndex = null; loadTree('', $('#tree'), true); },
  history: (kind, sha, message) => historyAction(kind, sha, message),
  toast: (message, kind) => toast(message, kind),
  timeAgo: date => timeAgo(date),
  layer: timeMachineLayer,
  later: (run, ms) => setTimeout(run, ms),
  cancel: timer => clearTimeout(timer)
});
$('#tmOpenBtn').addEventListener('click', () => openTimeMachine());
function openTimeMachine() { return timeMachine.open(); }
/* Back, Forward or an address typed: the reader has gone somewhere, and the timeline was for where they were. */
onRouteChange(() => timeMachine.close());

/* ================= FIND & REPLACE ================= */
/*
 * Find and replace in the file open (features/workbench/find-replace.ts):
 * every match marked, stepped through either way, searched again as the
 * file is edited; replaced one at a time or all, never in a file the reader
 * cannot change.
 */
const findReplace = createFindReplace({
  editor: () => state.cm || null,
  elements: () => ({
    bar: $('#findBar'), input: $('#findInput'), count: $('#findCount'), matchCase: $('#findCase'), regex: $('#findRegex'),
    replaceRow: $('#replaceRow'), replacement: $('#replaceInput')
  }),
  place: () => {
    try {
      const bar = document.querySelector('.editor-bar');
      /* The bar's own sticky offset, which is 0 where the editor's pane scrolls by itself. */
      const barTop = parseFloat(getComputedStyle(bar).top);
      const topOff = (Number.isFinite(barTop) ? barTop : 74) + bar.offsetHeight;
      $('#findBar').style.setProperty('--findtop', topOff + 'px');
    } catch {}
  },
  showEditor: () => switchTab('editor'),
  active: () => document.activeElement,
  toast: (message, kind) => toast(message, kind),
  later: (run, ms) => setTimeout(run, ms),
  cancel: timer => clearTimeout(timer)
});
function openFindPanel(prefill) { findReplace.open(prefill); }
function closeFindPanel() { findReplace.close(); }
$('#findInput').addEventListener('input', () => findReplace.typed());
$('#findInput').addEventListener('keydown', e => { if (findReplace.key(e, false)) e.preventDefault(); });
$('#replaceInput').addEventListener('keydown', e => { if (findReplace.key(e, true)) e.preventDefault(); });
$('#findNext').addEventListener('click', () => findReplace.step(1));
$('#findPrev').addEventListener('click', () => findReplace.step(-1));
$('#findClose').addEventListener('click', () => findReplace.close());
$('#findCase').addEventListener('click', () => findReplace.toggleCase());
$('#findRegex').addEventListener('click', () => findReplace.toggleRegex());
$('#replaceOne').addEventListener('click', () => findReplace.replaceOne());
$('#replaceAll').addEventListener('click', () => findReplace.replaceAll());

/* ================= THE HISTORY'S OWN ACTIONS ================= */
/*
 * A commit reverted, the repository restored to it, a file or folder
 * restored from it, or the branch hard-reset to it
 * (features/workbench/history-actions.ts), asked from the commit list and
 * the Time Machine; each for the repository and branch it was asked on.
 */
const historyActions = createHistoryActions({
  place: () => (state.work && state.work.repo ? { owner: state.work.owner, repo: state.work.repo, branch: state.work.branch } : null),
  confirm: options => modal(options),
  value: id => { const input = $('#' + id); return input ? input.value : null; },
  api: (path, options) => api(path, options),
  stepUp: (action, scope, path, options, label) => stepUpApi(action, scope, path, options, label),
  guarded: (body, branch) => guardedWrite(body, branch),
  committed: (commit, branch) => rememberHead(commit, branch),
  reread: () => { state.fileIndex = null; loadTree('', $('#tree'), true); commitList.load(true); refreshRate(); },
  toast: (message, kind) => toast(message, kind),
  escape: text => esc(text)
});
function historyAction(kind, sha, msg) { return historyActions.run(kind, sha, msg); }

/* ---------------- utils ---------------- */
/*
 * The batch commit (features/workbench/batch-commit.ts): the files queued in
 * batch mode, their blobs sent and landed as one commit, or as several once
 * the reader agrees; kept for the account, repository and branch they were
 * queued on, committed there, and let go with them.
 */
const batchCommit = createBatchCommit({
  here: place => uploadContextMatches(place),
  ask: request => modal(request),
  bar: {
    show: shown => { $('#batchBar').hidden = !shown; },
    info: text => { $('#batchInfo').textContent = text; },
    label: text => { $('#batchCommitBtn').textContent = text; },
    busy: busy => { $('#batchCommitBtn').disabled = busy; }
  },
  message: () => $('#uploadMsg').value.trim(),
  product: NV_PRODUCT_NAME,
  csrf: () => ensureCsrfToken(),
  request: () => new XMLHttpRequest(),
  commit: (place, message, ops) => api(`/api/repo/${place.owner}/${place.repo}/batch`, {
    method: 'POST', body: guardedWrite({ branch: place.branch, message, ops }, place.branch)
  }),
  head: (place, commit) => rememberHead(commit, place.branch),
  reread: rate => {
    state.fileIndex = null;
    loadTree('', $('#tree'), true);
    if (rate) refreshRate();
  },
  toast: (message, kind) => toast(message, kind),
  escape: text => esc(text)
});
$('#batchCommitBtn').addEventListener('click', () => batchCommit.commit());

window.addEventListener('beforeunload', e => {
  if ((state.file && state.file.dirty) || state.staged.length || batchCommit.count()) { e.preventDefault(); e.returnValue = ''; }
});
window.addEventListener('resize', () => { if (!isMobile()) { $('#side').classList.remove('open'); closeOverlay($('#sideScrim')); } });

/* ================= v3 MODULES ================= */

/* ---- unsaved drafts and recent files ---- */
/*
 * A file's unsaved draft, kept under its repository, branch and path and
 * offered when the file opens again, and the files a repository had open
 * lately (features/workbench/drafts.ts).
 */
const workPlace = () => (state.work && state.work.repo ? { owner: state.work.owner, repo: state.work.repo, branch: state.work.branch } : null);
const drafts = createDrafts({
  storage: () => offlineStorage(),
  place: () => workPlace(),
  epoch: () => state.uiEpoch,
  file: () => state.file,
  text: () => state.cm.getValue(),
  now: () => Date.now(),
  later: (run, ms) => setTimeout(run, ms),
  cancel: timer => clearTimeout(timer),
  document,
  anchor: () => $('.editor-bar'),
  ago: iso => timeAgo(iso),
  restored: content => {
    state.cm.setValue(content);
    pageStore.mutate('file', file => { file.dirty = true; });
    $('#commitFileBtn').disabled = false; $('#stageFileBtn').disabled = false; $('#diffBtn').disabled = false;
    toast('Draft restored', 'ok');
  }
});
function saveDraft() { drafts.save(); }
function flushDraft() { drafts.flush(); }
function dropDraft(p) { drafts.drop(p); }
function removeDraftBar() { drafts.removeBar(); }
function offerDraft(p, loadedText) { drafts.offer(p, loadedText); }
/* A page hidden can be ended without being told it is left: a waiting draft is written as it is hidden, too. */
window.addEventListener('pagehide', () => flushDraft());
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') flushDraft(); });
function getRecents() { return recentFiles(offlineStorage(), workPlace()); }
function rememberRecent(p) { rememberRecentFile(offlineStorage(), workPlace(), p); }

/* ---- Actions (CI) ---- */
/*
 * The repository's workflow runs (features/workbench/action-runs.ts): each a
 * card whose header opens its jobs, read once; a re-run asked once at a
 * time; a list drawn only for the repository it was read for, while open.
 */
const actionRuns = createActionRuns({
  document,
  host: () => $('#actionsList'),
  place: () => wPath(),
  opened: () => state.work,
  cached: path => apiCached(path, 30000),
  api: (path, init) => api(path, init),
  ago: iso => timeAgo(iso),
  escape: text => esc(text),
  capabilities: root => CapabilityUI.apply(root),
  reveal: box => revealDetail(box),
  toast: (message, kind) => toast(message, kind),
  open: url => window.open(url, '_blank', 'noopener')
});
function loadActions() { return actionRuns.load(); }
$('#actionsRefreshBtn').addEventListener('click', () => { transport.cache.clear(); loadActions(); });

/* ---- branch manager ---- */
/*
 * The repository's branches in a dialog, each deletable by a second press
 * (features/workbench/branch-manager.ts); a deleted branch leaves every list
 * the page offers.
 */
const branchManager = createBranchManager({
  document,
  place: () => (state.work && state.work.repo ? { owner: state.work.owner, repo: state.work.repo, branch: state.work.branch } : null),
  opened: () => state.work,
  open: request => { modal(request); },
  owns: () => modalOwner(),
  body: () => $('#modalBody'),
  api: (path, options) => api(path, options),
  listed: branches => pageStore.mutate('work', work => { work.branches = branches; }),
  removed: name => {
    ['#branchSelect', '#cmpBase', '#cmpHead'].forEach(s => {
      const o = [...$(s).options].find(o => o.value === name);
      if (o) o.remove();
    });
    pageStore.mutate('work', work => { work.branches = (work.branches || []).filter(b => b.name !== name); });
  },
  toast: (message, kind) => toast(message, kind)
});
function openBranchManager() { return branchManager.open(); }


/* The alpha's door, asked once the page is composed (app/session.ts). */
reader.start();
