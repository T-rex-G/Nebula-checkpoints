/*
 * The browser application's one entry, and the page composed.
 *
 * Every module imports what it uses, so nothing here is ordered for another
 * module's sake, with one exception: the probe comes first, because the
 * harness marker it reads and deletes must be gone before any other module of
 * the page has run (ADR-092).
 *
 * The page is composed area by area (apps/web/src/app/): the shell's services,
 * the chrome around the screens, who the page is for, the reader's home, the
 * repository open, the security tools and Safeguards, the editor, getting
 * around, the upload, what the repository is working on, and its history.
 * Each takes the areas made before it and is handed, as hooks, what it asks
 * of those made after it; a hook is asked only once the page is composed.
 * The order is the order the page added its listeners in, so a key or a
 * press reaches the same handlers in the same order.
 */
import 'codemirror/lib/codemirror.css';
import 'codemirror/theme/material-ocean.css';
import 'codemirror/theme/dracula.css';
import 'codemirror/theme/monokai.css';
import 'codemirror/theme/nord.css';
import 'codemirror/theme/ayu-mirage.css';
import 'codemirror/theme/base16-light.css';
import 'codemirror/theme/eclipse.css';
import './styles/style.css';
import './styles/rendered-audit.css';

import './platform/probe.ts';
import './visualizations/landing-stage.ts';
import './visualizations/landing-orbit.ts';
import './visualizations/landing-map.ts';
import './visualizations/light-waves.ts';

import { installSegmentKeys, settleSegment } from './components/segments.ts';
import { createRouteSync } from './features/shell/route-sync.ts';
import { parseFilters } from './features/findings/findings-model.ts';
import { requireGithubIdentity } from './features/access/session.ts';
import { currentRoute, formatRoute, onRouteChange, parseRoute, writeRoute } from './platform/router.ts';
import { pageStore, state } from './platform/page-state.ts';
import { composeShell } from './app/shell.ts';
import { composeChrome } from './app/chrome.ts';
import { composeSession } from './app/session.ts';
import { composeHome } from './app/home.ts';
import { composeRepository } from './app/repository.ts';
import { composeSecurity } from './app/security.ts';
import { composeSafeguards } from './app/safeguards.ts';
import { composeEditor } from './app/editor.ts';
import { composeNavigation } from './app/navigation.ts';
import { composeUpload } from './app/upload.ts';
import { composeCollaboration } from './app/collaboration.ts';
import { composeHistory } from './app/history.ts';
import { find, findAll, need, record } from './app/dom.ts';
import { workPath } from './app/work.ts';

/* A record the page keeps, to change inside the store's own change of it. */
const isEntry = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null;

/*
 * The page's shell (app/shell.ts): every request it makes, a sensitive action
 * authorized once, its short notices, Safe Passage, the overlays' motion and
 * the one dialog. A write refused because its branch moved reads the
 * repository again; an alpha session that ended or was revoked clears the
 * page and shows why before the refusal reaches the caller.
 */
const shell = composeShell({
  onBranchChanged: () => { if (state.work) queueMicrotask(() => { repository.header.refresh().catch(() => {}); }); },
  onAlphaEnded: code => reader.alphaEnded(code),
  repository: () => (state.work ? workPath() : null),
  dialogClosed: () => chrome.floatingActions.settle()
});
/*
 * A segmented control is a radio group by keyboard (components/segments.ts):
 * one stop for Tab, the choice made, and the arrow keys moving to the next
 * choice that can be made and making it.
 */
for (const group of findAll('.seg[role="radiogroup"]')) settleSegment(group);
installSegmentKeys(document);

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
  purgeLocalData: full => reader.purgeLocalData(full),
  broadcastIdentityBoundary: () => reader.broadcastIdentityBoundary(),
  signedOut: () => { state.me = null; shell.dialog.close(false); chrome.showSignIn(); },
  identityChanged: async () => {
    const me = requireGithubIdentity(await shell.transport.api('/api/me'));
    state.me = me;
    state.caps = me.caps || null;
    reader.applyCaps();
    reader.setAvatar(me.avatar);
  }
});

/* The address and the workbench, kept in step (features/shell/route-sync.ts). */
const routes = createRouteSync({
  page: () => chrome.pages.current(),
  work: () => record(state.work),
  tab: () => navigation.currentTab(),
  file: () => { const file = record(state.file); return typeof file?.path === 'string' && file.path ? file.path : null; },
  signedIn: () => Boolean(state.me),
  hash: () => location.hash,
  currentRoute: () => currentRoute(),
  parseRoute: hash => parseRoute(hash),
  formatRoute: route => formatRoute(route),
  writeRoute: (route, options) => writeRoute(route, options),
  findingsOffered: () => security.findings.offered(),
  showFindings: query => security.findings.show(parseFilters(query)),
  openRepo: (owner, repo) => repository.open(owner, repo),
  branches: () => { const select = find<HTMLSelectElement>('#branchSelect'); return select ? Array.from(select.options, option => option.value) : []; },
  selectBranch: branch => {
    const select = need<HTMLSelectElement>('#branchSelect');
    select.value = branch;
    select.dispatchEvent(new Event('change'));
  },
  startOnBranch: branch => {
    pageStore.mutate('work', work => { if (isEntry(work)) work.branch = branch; });
    need<HTMLSelectElement>('#branchSelect').value = branch;
    state.fileIndex = null;
    void repository.loadTree('', need('#tree'), true);
  },
  switchTab: tab => navigation.switchTab(tab),
  openFile: path => editing.openFile(path)
});
onRouteChange(() => { void routes.apply(); });

/*
 * Who the page is for (app/session.ts): the start, signing in and out, the
 * accounts of the session, what this browser holds for a reader and lets go
 * of when the reader changes, the repositories kept for offline use, what
 * the deployment and the account allow, and the bell.
 */
const reader = composeSession(shell, chrome, {
  offerUploads: offer => upload.choices.offered(offer),
  relabelUploads: () => upload.choices.relabel(),
  restoreRoute: () => routes.restore(),
  showOverview: arrive => home.showOverview(arrive),
  refreshSafety: () => security.safety.refresh(),
  flushQueue: () => historyTools.offlineQueue.sync(),
  loadPosture: () => home.posture.load(),
  loadSecurityPosture: () => home.posture.loadSecurity(),
  loadRepos: reset => home.loadRepos(reset),
  updateNetBar: () => historyTools.offlineQueue.paint(),
  isOfflineError: error => historyTools.isOfflineError(error),
  clearActivityFeed: () => home.activityFeed.clear(),
  clearPosture: () => home.posture.clear(),
  clearGovernanceState: () => security.governance.clear(),
  clearExposureState: () => security.exposure.clear(),
  clearAuditState: () => security.audit.clear(),
  clearSiteScanState: () => security.siteCheck.clear(),
  forgetRepositoryWork: () => repository.forget(),
  closeTimeMachine: () => historyTools.timeMachine.close()
});

/*
 * The reader's home (app/home.ts): the overview, with its pulse, its readings
 * and its cards; the repositories, listed, filtered and opened; and a new
 * repository made.
 */
const home = composeHome(shell, chrome, {
  openRepo: (owner, repo) => repository.open(owner, repo),
  switchTab: tab => navigation.switchTab(tab),
  clearFindings: () => security.findings.clear(),
  invalidateFindings: () => security.findings.invalidate(),
  findingsOffered: () => security.findings.offered(),
  showFindings: filters => security.findings.show(parseFilters(filters)),
  loadPulls: () => collaboration.pulls.load()
});
/* Back to the repositories from the workbench: staged changes are not dropped without asking. */
need('#backBtn').addEventListener('click', () => {
  if (state.staged.length && !confirm('You have staged changes that will be lost. Leave anyway?')) return;
  state.staged = [];
  editing.staged.count();
  void chrome.showPage('repos');
});

/*
 * The repository open in the workbench (app/repository.ts): opened, named and
 * let go of; another chosen when a tool asks for one; its header's controls;
 * the files card; the file tree and an entry's menu; and the provider's rate.
 * Each tool's views, cleared together when another repository is opened and
 * read again by Refresh, are named here.
 */
const repository = composeRepository(shell, chrome, {
  arriving: () => reader.arriving(),
  currentTab: () => navigation.currentTab(),
  switchTab: tab => navigation.switchTab(tab),
  views: [
    () => security.governance.clear(),
    () => security.exposure.clear(),
    () => security.audit.clear(),
    () => safeguarding.screen.reset(),
    () => navigation.neural.loaded()?.reset()
  ],
  commits: { reset: () => collaboration.commits.clear(), load: () => collaboration.commits.load(true) },
  reread: {
    pulls: () => collaboration.pulls.load(),
    issues: () => collaboration.issues.load(),
    releases: () => collaboration.releases.load(),
    actions: () => historyTools.runs.load(),
    governance: () => security.governance.load(true),
    safeguards: () => safeguarding.render({ fresh: true }),
    exposure: () => security.loadExposure(),
    audit: () => security.audit.reread(),
    neural: () => navigation.neural.loaded()?.refresh()
  },
  redraw: {
    safeguards: () => safeguarding.render(),
    audit: () => security.audit.paint(),
    neural: () => navigation.neural.loaded()?.refresh()
  },
  openFile: path => editing.openFile(path),
  closeFile: () => editing.closeFile(),
  emptyWorkbench: () => {
    editing.closeFile();
    state.staged = [];
    editing.staged.count();
    state.fileIndex = null;
    for (const selector of ['#uploadQueue', '#actionsList']) need(selector).innerHTML = '';
    collaboration.commits.clear();
    collaboration.pulls.clear();
    collaboration.issues.clear();
    collaboration.releases.clear();
    collaboration.comparison.clear();
    upload.batch.clear();
  },
  forgetWork: () => {
    upload.batch.clear();
    navigation.neural.loaded()?.reset();
  },
  saveRoute: () => routes.save(),
  closeDrawer: () => navigation.drawer.close(),
  isProtected: path => security.safety.isProtected(path),
  moveFolder: path => safeguarding.folderFlows.move(path),
  deleteFolder: path => safeguarding.folderFlows.remove(path),
  toggleProtect: path => security.safety.toggleProtect(path)
});

/*
 * The security tools (app/security.ts): governance at work; the Exposure
 * screen, its view and its controls; the safety record and the locked paths;
 * the deployed site's check; the repository audit with its kept history and
 * the team's decisions; and the findings inbox across the workspace.
 */
const security = composeSecurity(shell, chrome, {
  currentTab: () => navigation.currentTab(),
  switchTab: tab => navigation.switchTab(tab),
  openFile: path => editing.openFile(path),
  showOverview: () => home.showOverview(),
  openRepositoryTool: (owner, repo, tool) => home.openRepositoryTool(owner, repo, tool),
  invalidatePosture: () => home.posture.invalidate(),
  openSafeguards: () => safeguarding.open(),
  wroteRoute: route => routes.wrote(route)
});
/*
 * Safeguards (app/safeguards.ts): the screen, a snapshot and a recovery, the
 * exports, the security scan, the branch's file index, a folder moved or
 * deleted, and the repository deleted.
 */
const safeguarding = composeSafeguards(shell, chrome, security, {
  currentTab: () => navigation.currentTab(),
  switchTab: tab => navigation.switchTab(tab),
  pickRepository: (target, options) => repository.picker.pick(target, options),
  invalidatePosture: () => home.posture.invalidate(),
  refreshRepository: () => { repository.header.refresh().catch(() => {}); },
  reloadTree: () => repository.workspace.reloadTree(),
  loadRepos: reset => home.loadRepos(reset)
});

/*
 * The editor (app/editor.ts): the editor itself; a file opened, previewed or
 * offered as a download; the views of the file open; a file's unsaved draft
 * and the files opened lately; find and replace; a file's own actions; and
 * the staged changes with their reviewed commit.
 */
const editing = composeEditor(shell, repository, {
  showEditor: () => navigation.switchTab('editor'),
  saveRoute: () => routes.save(),
  queueCommit: (op, error) => historyTools.offlineQueue.queue(op, error),
  closeDrawer: () => navigation.drawer.close()
});

/*
 * Getting around (app/navigation.ts): the workbench's sections and the
 * Neural view, loaded the first time it is shown; the sheet and the phone's
 * file drawer, with the bottom bar; the command palette and its commands;
 * the rail's destinations; and the page's own keys.
 */
const navigation = composeNavigation(shell, chrome, reader, home, repository, security, safeguarding, editing, {
  loadCommits: () => { void collaboration.commits.load(true); },
  loadPulls: () => { void collaboration.pulls.load(); },
  refreshPullGate: () => { void collaboration.gate.refresh(); },
  loadIssues: () => { void collaboration.issues.load(); },
  loadReleases: () => { void collaboration.releases.load(); },
  loadActions: () => { void historyTools.runs.load(); },
  openBranchManager: () => { void historyTools.branches.open(); },
  openTimeMachine: () => { void historyTools.timeMachine.open(); },
  timeMachine: {
    isOpen: () => historyTools.timeMachine.isOpen(),
    close: () => historyTools.timeMachine.close(),
    tab: shift => historyTools.timeMachineLayer.tab(shift)
  },
  saveRoute: push => routes.save(push)
});

/*
 * Files sent to the open repository (app/upload.ts): the drop zone and the
 * pickers; how the next files are sent; a zip given whole; the queue; one
 * file's upload, with its card and its Retry; and the batch, landed as one
 * commit.
 */
const upload = composeUpload(shell, reader, repository);

/*
 * What the open repository is working on (app/collaboration.ts): the
 * commits of the branch, each one's diff under it; the pull requests, with
 * the audit's gate; the issues; the releases; and two branches compared.
 */
const collaboration = composeCollaboration(shell, repository, security, {
  switchTab: tab => navigation.switchTab(tab),
  historyAction: (action, sha, message) => historyTools.actions.run(action, sha, message)
});

/*
 * The open repository's history and its running work (app/history.ts):
 * commits made while offline, kept until they can be sent; the Time Machine;
 * a commit reverted, restored or reset to; the workflow runs; and the
 * branches, each deletable.
 */
const historyTools = composeHistory(shell, repository, collaboration);

/* A page left with unsaved edits, staged changes or a batch waiting asks first. */
window.addEventListener('beforeunload', event => {
  if (!(record(state.file)?.dirty || state.staged.length || upload.batch.count())) return;
  event.preventDefault();
  /* Older engines ask only when this is set. */
  event.returnValue = '';
});

/* The alpha's door, asked once the page is composed (app/session.ts). */
reader.start();
