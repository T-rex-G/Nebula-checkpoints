/* ============================================================
   NEBULAVERSE-X — app.js
   ============================================================ */
'use strict';
import * as findingsInbox from '../features/findings/findings-model.ts';
import { installSegmentKeys, selectSegment as markSegment, settleSegment } from '../components/segments.ts';
import { createRouteSync } from '../features/shell/route-sync.ts';
import { currentRoute, formatRoute, onRouteChange, parseRoute, writeRoute } from '../platform/router.ts';
import { pageStore, state } from '../platform/page-state.ts';
import { composeShell } from '../app/shell.ts';
import { composeChrome } from '../app/chrome.ts';
import { composeSession } from '../app/session.ts';
import { composeHome } from '../app/home.ts';
import { composeRepository } from '../app/repository.ts';
import { composeSecurity } from '../app/security.ts';
import { composeSafeguards } from '../app/safeguards.ts';
import { composeEditor } from '../app/editor.ts';
import { composeNavigation } from '../app/navigation.ts';
import { composeUpload } from '../app/upload.ts';
import { composeCollaboration } from '../app/collaboration.ts';
import { composeHistory } from '../app/history.ts';
import { workPath as wPath } from '../app/work.ts';
import { requireGithubIdentity } from '../features/access/session.ts';
import { branchProtected as isProtectedBranch, fillBranchSelect as fillBranches } from '../features/repositories/repository-branches.ts';

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];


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
  leavingWorkbench: () => historyTools.timeMachine.close(),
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
  offerUploads: offer => upload.choices.offered(offer),
  relabelUploads: () => upload.choices.relabel(),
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
  closeTimeMachine: () => historyTools.timeMachine.close()
});
function purgeLocalData(full) { return reader.purgeLocalData(full); }
function broadcastIdentityBoundary() { reader.broadcastIdentityBoundary(); }
function applyCaps() { reader.applyCaps(); }
function setAvatar(url) { reader.setAvatar(url); }
function runCapabilityAction(feature, action) { return reader.runCapabilityAction(feature, action); }
function runtimeLimitsKnown() { return reader.runtimeLimitsKnown(); }
function loadRuntimeConfig() { return reader.loadRuntimeConfig(); }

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
    () => { const view = navigation.neural.loaded(); if (view) view.reset(); }
  ],
  commits: { reset: () => collaboration.commits.clear(), load: () => collaboration.commits.load(true) },
  reread: {
    pulls: () => loadPRs(),
    issues: () => loadIssues(),
    releases: () => loadReleases(),
    actions: () => loadActions(),
    governance: () => loadGovernanceTwin(true),
    safeguards: () => renderSafeguards({ fresh: true }),
    exposure: () => loadExposure(),
    audit: () => rereadAudit(),
    neural: () => { const view = navigation.neural.loaded(); if (view) view.refresh(); }
  },
  redraw: {
    safeguards: () => renderSafeguards(),
    audit: () => paintAudit(),
    neural: () => { const view = navigation.neural.loaded(); if (view) view.refresh(); }
  },
  openFile: path => openFile(path),
  closeFile: () => closeFile(),
  emptyWorkbench: () => {
    closeFile();
    state.staged = []; renderStagedCount();
    state.fileIndex = null;
    ['#uploadQueue', '#actionsList'].forEach(s => { $(s).innerHTML = ''; });
    collaboration.commits.clear();
    collaboration.pulls.clear();
    collaboration.issues.clear();
    collaboration.releases.clear();
    collaboration.comparison.clear();
    upload.batch.clear();
  },
  forgetWork: () => {
    upload.batch.clear();
    const view = navigation.neural.loaded();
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

/*
 * The editor (app/editor.ts): the editor itself; a file opened, previewed or
 * offered as a download; the views of the file open; a file's unsaved draft
 * and the files opened lately; find and replace; a file's own actions; and
 * the staged changes with their reviewed commit.
 */
const editing = composeEditor(shell, repository, {
  showEditor: () => switchTab('editor'),
  saveRoute: () => saveRoute(),
  queueCommit: (op, error) => queueCommit(op, error),
  closeDrawer: () => closeDrawer()
});
function openFile(p) { return editing.openFile(p); }
function closeFile() { editing.closeFile(); }
function renderStagedCount() { editing.staged.count(); }
function openStagePanel() { editing.staged.open(); }
function closeStagePanel() { editing.staged.close(); }
function openFindPanel(prefill) { editing.findReplace.open(prefill); }
function getRecents() { return editing.recents(); }

/* ================= NAVIGATION (adaptive) ================= */
/*
 * Getting around (app/navigation.ts): the workbench's sections and the
 * Neural view, loaded the first time it is shown; the sheet and the phone's
 * file drawer, with the bottom bar; the command palette and its commands;
 * the rail's destinations; and the page's own keys.
 */
const navigation = composeNavigation(shell, chrome, reader, home, repository, security, safeguarding, editing, {
  loadCommits: () => collaboration.commits.load(true),
  loadPulls: () => loadPRs(),
  refreshPullGate: () => collaboration.gate.refresh(),
  loadIssues: () => loadIssues(),
  loadReleases: () => loadReleases(),
  loadActions: () => loadActions(),
  openBranchManager: () => openBranchManager(),
  openTimeMachine: () => openTimeMachine(),
  timeMachine: { isOpen: () => historyTools.timeMachine.isOpen(), close: () => historyTools.timeMachine.close(), tab: shift => historyTools.timeMachineLayer.tab(shift) },
  saveRoute: push => saveRoute(push)
});
function currentTab() { return navigation.currentTab(); }
function switchTab(name) { navigation.switchTab(name); }
function closeDrawer() { navigation.drawer.close(); }

/* ================= UPLOAD ================= */
/*
 * Files sent to the open repository (app/upload.ts): the drop zone and the
 * pickers; how the next files are sent; a zip given whole; the queue; one
 * file's upload, with its card and its Retry; and the batch, landed as one
 * commit.
 */
const upload = composeUpload(shell, reader, repository);


/* ================= COMMITS, PULL REQUESTS, ISSUES, RELEASES, COMPARE ================= */
/*
 * What the open repository is working on (app/collaboration.ts): the
 * commits of the branch, each one's diff under it; the pull requests, with
 * the audit's gate; the issues; the releases; and two branches compared.
 */
const collaboration = composeCollaboration(shell, repository, security, {
  switchTab: tab => switchTab(tab),
  historyAction: (action, sha, message) => historyAction(action, sha, message)
});
function loadPRs() { return collaboration.pulls.load(); }
function loadIssues() { return collaboration.issues.load(); }
function loadReleases() { return collaboration.releases.load(); }
function revealDetail(box) { collaboration.reveal(box); }
function renderDiffFiles(host, files) { collaboration.diffFiles(host, files); }

/* ================= HISTORY ================= */
/*
 * The open repository's history and its running work (app/history.ts):
 * commits made while offline, kept until they can be sent; the Time Machine;
 * a commit reverted, restored or reset to; the workflow runs; and the
 * branches, each deletable.
 */
const historyTools = composeHistory(shell, repository, collaboration);
function queueCommit(op, e) { return historyTools.offlineQueue.queue(op, e); }
function flushQueue(manual) { return historyTools.offlineQueue.sync(manual); }
function updateNetBar(mode) { return historyTools.offlineQueue.paint(mode); }
function isOfflineError(e) { return historyTools.isOfflineError(e); }
function openTimeMachine() { return historyTools.timeMachine.open(); }
function historyAction(kind, sha, msg) { return historyTools.actions.run(kind, sha, msg); }
function loadActions() { return historyTools.runs.load(); }
function openBranchManager() { return historyTools.branches.open(); }

/* ---------------- utils ---------------- */
window.addEventListener('beforeunload', e => {
  if ((state.file && state.file.dirty) || state.staged.length || upload.batch.count()) { e.preventDefault(); e.returnValue = ''; }
});

/* The alpha's door, asked once the page is composed (app/session.ts). */
reader.start();
