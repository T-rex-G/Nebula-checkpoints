/* ============================================================
   NEBULAVERSE-X — app.js
   ============================================================ */
'use strict';
import * as findingsInbox from '../features/findings/findings-model.ts';
import { createLayer, focusWithin, visibleStop } from '../features/workbench/workbench-layers.ts';
import { createTimeMachine } from '../features/workbench/time-machine.ts';
import { createHistoryActions } from '../features/workbench/history-actions.ts';
import { createBranchManager } from '../features/workbench/branch-manager.ts';
import { renderDiffFiles as drawDiffFiles } from '../components/diff-view.ts';
import { installSegmentKeys, selectSegment as markSegment, settleSegment } from '../components/segments.ts';
import { createRouteSync } from '../features/shell/route-sync.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import { createActionRuns } from '../features/workbench/action-runs.ts';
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
import { composeEditor } from '../app/editor.ts';
import { composeNavigation } from '../app/navigation.ts';
import { composeUpload } from '../app/upload.ts';
import { renderMarkdownInto } from '../components/markdown.ts';
import { guardedWrite, rememberHead, workPath as wPath } from '../app/work.ts';
import { requireGithubIdentity } from '../features/access/session.ts';
import { escapeHtml as esc } from '../platform/html.ts';
import { timeAgo } from '../platform/text.ts';
import { EMPTY_ICON, META_ICON } from '../components/icons.ts';
import { branchProtected as isProtectedBranch, fillBranchSelect as fillBranches } from '../features/repositories/repository-branches.ts';
import { auditMoment } from '../features/uranus/audit-triage-controller.ts';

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
  closeTimeMachine: () => timeMachine.close()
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
    commitList.clear();
    pullList.clear();
    issueList.clear();
    releaseList.clear();
    comparison.clear();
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
  loadCommits: () => commitList.load(true),
  loadPulls: () => loadPRs(),
  refreshPullGate: () => pullGate.refresh(),
  loadIssues: () => loadIssues(),
  loadReleases: () => loadReleases(),
  loadActions: () => loadActions(),
  openBranchManager: () => openBranchManager(),
  openTimeMachine: () => openTimeMachine(),
  timeMachine: { isOpen: () => timeMachine.isOpen(), close: () => timeMachine.close(), tab: shift => timeMachineLayer.tab(shift) },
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
    stops: () => $$('#tmOverlay button, #tmOverlay input').filter(visibleStop),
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
window.addEventListener('beforeunload', e => {
  if ((state.file && state.file.dirty) || state.staged.length || upload.batch.count()) { e.preventDefault(); e.returnValue = ''; }
});

/* ================= v3 MODULES ================= */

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
