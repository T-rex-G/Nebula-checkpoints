/*
 * The reader's home, composed: the overview, with its pulse, its readings and
 * its cards; the repositories, listed, filtered and opened, with the pulse
 * over them; and a new repository made. What it asks of the rest of the page
 * -- a repository opened, a tool of it chosen, the findings inbox and the
 * pull requests' list -- is handed in by `hooks`, and asked for only when it
 * is needed, by which time the rest is composed.
 */

import { state, pageStore } from '../platform/page-state.ts';
import { createRepositoryList } from '../features/repositories/repository-list-controller.ts';
import type { RepositoryList } from '../features/repositories/repository-list-controller.ts';
import { render as renderGalaxyPulseGrid } from '../features/repositories/GalaxyPulse.tsx';
import RepoSigil from '../features/repositories/repo-sigil.ts';
import { createOverview } from '../features/overview/overview-controller.ts';
import type { Overview } from '../features/overview/overview-controller.ts';
import { greeting, localSnapshotKeys, paintCoreLine, paintCoreState, wireCorePointer } from '../features/overview/overview-core.ts';
import { render as drawOverviewPulse } from '../features/overview/OverviewPulse.tsx';
import { clearActivityFeed as clearActivityFeedCard, render as renderWorkspacePulseCards, renderActivityFeed } from '../features/overview/WorkspacePulse.tsx';
import { createActivityFeed } from '../features/overview/activity-feed-controller.ts';
import type { ActivityFeed } from '../features/overview/activity-feed-controller.ts';
import { paintBoundary } from '../features/overview/boundary-line.ts';
import { createPosture } from '../features/posture/posture-controller.ts';
import type { Posture } from '../features/posture/posture-controller.ts';
import { render as renderSecurityPostureCard } from '../features/posture/SecurityPosture.tsx';
import { createPullBoard } from '../features/posture/pull-board-controller.ts';
import { render as renderPullBoardCard } from '../features/posture/PullBoard.tsx';
import type { PullBoard } from '../features/posture/pull-board-controller.ts';
import { offlineError } from '../features/workbench/offline-queue.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import { selectSegment } from '../components/segments.ts';
import { repaintCard } from '../components/held-repaint.ts';
import { timeAgo } from '../platform/text.ts';
import type { Shell } from './shell.ts';
import type { Chrome } from './chrome.ts';
import { find, findAll, need, record } from './dom.ts';

export interface HomeHooks {
  /* A repository opened in the workbench: true once it is, null when another opening replaced this one. */
  readonly openRepo: (owner: string, repo: string) => Promise<boolean | null>;
  readonly switchTab: (tab: string) => void;
  /* The findings inbox: let go of, read again, offered where the deployment has one, and shown filtered. */
  readonly clearFindings: () => void;
  readonly invalidateFindings: () => void;
  readonly findingsOffered: () => boolean;
  readonly showFindings: (filters: string) => void;
  /* The open repository's pull requests read. */
  readonly loadPulls: () => void;
}

export interface Home {
  readonly repositoryList: RepositoryList;
  readonly overview: Overview;
  readonly activityFeed: ActivityFeed;
  readonly posture: Posture;
  readonly pullBoard: PullBoard;
  readonly loadRepos: (reset: boolean) => Promise<void>;
  readonly showOverview: (arrive?: boolean) => void;
  readonly createRepository: () => Promise<void>;
  /* A repository opened at one of its tools. */
  readonly openRepositoryTool: (owner: string, repo: string, tab: string) => Promise<void>;
}

/* A failure that never reached the server, as the browser tells it. */
const isOffline = (error: unknown): boolean => offlineError(error, navigator.onLine);

export function composeHome(shell: Shell, chrome: Chrome, hooks: HomeHooks): Home {
  const { api, apiCached } = shell.transport;
  const toast = (message: string, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };

  /*
   * The pulse over the repository list (features/repositories/GalaxyPulse.tsx):
   * what this session actually loaded, each measure with its own source.
   */
  function renderGalaxyPulse(repos: readonly unknown[]): void {
    const section = find('#reposPulse');
    const grid = find('#reposPulseGrid');
    if (!section || !grid) return;
    section.hidden = !renderGalaxyPulseGrid(grid, Array.isArray(repos) ? repos : []);
  }

  /* The repository list (features/repositories/repository-list-controller.ts). */
  const repositoryList = createRepositoryList({
    api,
    state,
    appendRepos: batch => pageStore.mutate('repos', repos => { repos.push(...batch); }),
    grid: () => need('#repoGrid'),
    moreButton: () => need('#moreReposBtn'),
    cards: () => findAll('#repoGrid .repo-card'),
    createCard: () => document.createElement('div'),
    sigil: fullName => RepoSigil.render(fullName),
    timeAgo: iso => timeAgo(typeof iso === 'string' ? iso : null),
    open: (owner, name) => hooks.openRepo(owner, name),
    filterText: () => String(find<HTMLInputElement>('#repoFilter')?.value ?? ''),
    openAny: () => ({
      input: find<HTMLInputElement>('#repoFilter'), card: find('#repoOpenAny'), hint: find('#repoOpenAnyHint'),
      title: find('#repoOpenAnyName'), sub: find('#repoOpenAnySub'), button: find('#repoOpenAnyBtn')
    }),
    renderGalaxyPulse: repos => renderGalaxyPulse(repos),
    renderWorkspacePulse: repos => overview.renderPulse(repos),
    toast
  });
  const loadRepos = (reset: boolean): Promise<void> => repositoryList.load(reset);
  need('#moreReposBtn').addEventListener('click', () => { void repositoryList.more(); });
  const sort = need<HTMLSelectElement>('#repoSort');
  sort.addEventListener('change', () => { void repositoryList.sort(sort.value); });
  /* One control, on the screen the action belongs to. */
  const newRepository = find('#newRepoBtnRepos');
  if (newRepository) newRepository.addEventListener('click', () => { void createRepository(); });
  const filter = need<HTMLInputElement>('#repoFilter');
  filter.addEventListener('input', () => repositoryList.filter(filter.value));
  filter.addEventListener('keydown', event => {
    if (event.key !== 'Enter' || !repositoryList.enter()) return;
    event.preventDefault();
    need('#repoOpenAnyBtn').click();
  });
  need('#repoOpenAnyBtn').addEventListener('click', event => {
    const button = event.currentTarget instanceof HTMLElement ? event.currentTarget : null;
    if (button) void repositoryList.openAny(button.dataset.owner, button.dataset.name);
  });
  /*
   * The brand mark leads to the overview, which is the design's authenticated
   * home. Where a session lands after sign-in is left alone for now: that is a
   * change to the qualified tester journey rather than a change of surface,
   * and it belongs in its own change with its own evidence.
   */
  need('#homeBtn').addEventListener('click', () => showOverview());
  find('#ovHomeBtn')?.addEventListener('click', () => showOverview());
  find('#ovGoRepos')?.addEventListener('click', () => { void chrome.showPage('repos'); });
  find('#ovOpenBrowser')?.addEventListener('click', () => { void chrome.showPage('repos'); });

  /*
   * The overview (features/overview/overview-controller.ts): shown for whoever
   * is signed in, its readings asked for, and its pulse -- the summary row
   * (overview-pulse.ts, OverviewPulse.tsx), the core's rail and line
   * (overview-core.ts) and the cards -- drawn from one measurement of what the
   * session holds.
   */
  const overview = createOverview({
    state,
    capabilities: CapabilityUI,
    localSnapshots: () => localSnapshotKeys(() => localStorage),
    greet: () => { const who = find('#ovWho'); if (who) who.textContent = greeting(state.me); },
    paintCoreState: () => paintCoreState(find('#ovCoreScope'), find('#ovCoreLive'), state.me),
    paintCoreLine: pulse => paintCoreLine(find('#ovCoreLine'), pulse, state.me, (line, draw) => repaintCard(line, draw)),
    row: () => ({ section: find('#ovPulse'), grid: find('#ovPulseGrid') }),
    drawRow: (section, grid, measures) => drawOverviewPulse(section, grid, measures),
    cards: () => ({ trust: find('#wpTrust'), signals: find('#wpSignals'), activity: find('#wpActivity') }),
    drawCards: (hosts, pulse) => { renderWorkspacePulseCards(hosts, pulse); },
    readings: {
      scanner: () => posture.loadScanner(),
      posture: () => posture.load(),
      security: () => posture.loadSecurity(),
      feed: () => activityFeed.load(),
      renderSecurity: () => posture.renderSecurity()
    },
    board: { watch: () => pullBoard.watch(), visible: () => pullBoard.visible(), load: () => pullBoard.load(), render: () => pullBoard.render() },
    showPage: name => chrome.showPage(name)
  });
  const showOverview = (arrive = true): void => overview.show(arrive);
  wireCorePointer(find('#ovCore'), window.matchMedia ? query => window.matchMedia(query) : null, () => state.settings.motion);

  /*
   * The recent-activity feed (features/overview/activity-feed-controller.ts):
   * read once per identity and again on Refresh, every failure drawn.
   */
  const activityFeed = createActivityFeed({
    state,
    api: path => api(path),
    root: () => find('#wpFeed'),
    refresh: () => find<HTMLButtonElement>('#wpFeedRefresh'),
    draw: (root, current) => { renderActivityFeed(root, current); },
    erase: root => clearActivityFeedCard(root),
    now: () => Date.now()
  });
  find('#wpFeedRefresh')?.addEventListener('click', () => { void activityFeed.load(true); });

  /*
   * The workspace posture, the security posture card and upload scanning
   * (features/posture/posture-controller.ts), the open pull requests across
   * the workspace (features/posture/pull-board-controller.ts), and the rail's
   * boundary line (features/overview/boundary-line.ts): each read for the
   * identity that asked, and dropped when another is here.
   */
  const posture = createPosture({
    state,
    api: path => api(path),
    now: () => Date.now(),
    isOffline,
    capability: name => CapabilityUI.decision(name).status,
    paintBoundary: boundary => paintBoundary(find('#navBoundary'), boundary),
    renderPulse: () => overview.renderPulse(),
    clearFindings: () => hooks.clearFindings(),
    invalidateFindings: () => hooks.invalidateFindings(),
    clearPullBoard: () => pullBoard.clear(),
    section: () => find('#wpPostureSection'),
    host: () => find('#wpPosture .wp-body'),
    draw: (host, view, actions) => renderSecurityPostureCard(host, view, actions),
    openTool: (owner, repo, tab) => { void openRepositoryTool(owner, repo, tab); },
    inbox: () => (hooks.findingsOffered() ? filters => hooks.showFindings(filters || '') : null)
  });
  async function openRepositoryTool(owner: string, repo: string, tab: string): Promise<void> {
    const opened = await hooks.openRepo(owner, repo);
    if (opened) hooks.switchTab(tab);
  }
  const pullBoard = createPullBoard({
    state,
    api: path => api(path),
    cached: (path, ttl) => apiCached(path, ttl),
    keep: (path, value) => shell.transport.cache.set(path, value),
    isOffline,
    now: () => Date.now(),
    capability: name => CapabilityUI.decision(name).status,
    section: () => find('#wpPullsSection'),
    host: () => find('#wpPulls .wp-body'),
    draw: (host, view, actions) => renderPullBoardCard(host, view, actions),
    intersection: typeof IntersectionObserver === 'function' ? (seen, options) => new IntersectionObserver(seen, options) : null,
    chooseOpenList: () => selectSegment(find('#prState'), button => button.dataset.v === 'open'),
    openTool: (owner, repo, tab) => openRepositoryTool(owner, repo, tab),
    listDrawn: () => !find('#prList .skeleton'),
    loadPulls: () => hooks.loadPulls()
  });

  /*
   * One handler, two controls. The top bar carries this above the breakpoint
   * and the repositories filter row carries it below, because the bar had no
   * room for it on a phone -- but they are the same action, so they share the
   * same function rather than growing a second copy that can drift from it.
   */
  async function createRepository(): Promise<void> {
    const accountScope = record(state.me)?.offlineCacheScope;
    const ok = await shell.modal({
      title: 'New repository',
      bodyHTML: `
      <label class="field-label" for="nrName">Name</label><input id="nrName" type="text" placeholder="my-nebula" autocapitalize="off" autocorrect="off" spellcheck="false">
      <label class="field-label" for="nrDesc">Description</label><input id="nrDesc" type="text" placeholder="Optional">
      <label class="check"><input type="checkbox" id="nrPriv" checked> Private</label>`,
      okText: 'Create'
    });
    if (!ok) return;
    const name = need<HTMLInputElement>('#nrName').value.trim();
    if (!name) return;
    const stillHere = (): boolean => { const me = record(state.me); return !!me && me.offlineCacheScope === accountScope; };
    if (!stillHere()) { toast('Account changed \u2014 reopen repository creation.', 'err'); return; }
    try {
      const created = record(await api('/api/repos', { method: 'POST', body: { name, description: need<HTMLInputElement>('#nrDesc').value, isPrivate: need<HTMLInputElement>('#nrPriv').checked } }));
      const fullName = typeof created?.full_name === 'string' ? created.full_name : '';
      const [owner = '', repository = ''] = fullName.split('/');
      /* An answer that names no repository says nothing was made: it is not said to have been. */
      if (!owner || !repository) throw new Error('The new repository was not named in the answer.');
      toast(`Created and verified ${fullName} \u2726`, 'ok');
      if (!stillHere()) return;
      await hooks.openRepo(owner, repository);
    } catch (error) { shell.presentError(error); }
  }

  /* The repositories' summary opened and closed, and the list read again from its first page. */
  const summaryToggle = need('#reposSummaryToggle');
  summaryToggle.addEventListener('click', () => {
    const expanded = summaryToggle.getAttribute('aria-expanded') !== 'true';
    summaryToggle.setAttribute('aria-expanded', String(expanded));
    need('#reposPulse').dataset.expanded = String(expanded);
  });
  need('#reposRefreshBtn').addEventListener('click', () => { void loadRepos(true); });

  return Object.freeze({ repositoryList, overview, activityFeed, posture, pullBoard, loadRepos, showOverview, createRepository, openRepositoryTool });
}
