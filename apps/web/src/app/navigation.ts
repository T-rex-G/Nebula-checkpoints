/*
 * Getting around the page, composed: the workbench's sections, one shown,
 * and the Neural view among them, loaded the first time it is shown; the
 * layers over the workbench -- the sheet of more actions, and on a phone the
 * file drawer -- with the phone's bottom bar that opens them; the command
 * palette and its commands; the rail's destinations; and the page's own
 * keys. What it asks of the rest of the page -- each list read as its
 * section is first shown, the branch manager, the Time Machine, the address
 * written -- is handed in by `hooks`, and asked for only when it is needed,
 * by which time the rest is composed.
 */

import { anchorOverlayOrigin } from '../components/overlay-origin.ts';
import { state } from '../platform/page-state.ts';
import { createSections, createLazyView } from '../features/workbench/sections.ts';
import type { LazyView, Sections } from '../features/workbench/sections.ts';
import { createLayer, createPageKeys, focusWithin, keepTab, visibleStop } from '../features/workbench/workbench-layers.ts';
import type { Layer } from '../features/workbench/workbench-layers.ts';
import { createCommandPalette } from '../features/workbench/command-palette.ts';
import type { CommandPalette } from '../features/workbench/command-palette.ts';
import { paletteCommands } from '../features/workbench/palette-commands.ts';
import type { NeuralMap } from '../features/neural/neural-map.ts';
import { isNeuralWork } from '../features/neural/neural-reading.ts';
import type { NeuralWork } from '../features/neural/neural-reading.ts';
import { DISPOSITION_WORDS, ruleLabel } from '../features/exposure/exposure-words.ts';
import { isRepositoryTool } from '../features/shell/rail.ts';
import { pickTool } from '../features/repositories/repository-picker.ts';
import { VISITOR_TABS } from '../features/repositories/recent-repositories.ts';
import CapabilityUI from '../features/capabilities/capability-ui.ts';
import type { Shell } from './shell.ts';
import type { Chrome } from './chrome.ts';
import type { PageSession } from './session.ts';
import type { Home } from './home.ts';
import type { Repository } from './repository.ts';
import type { Security } from './security.ts';
import type { PageSafeguards } from './safeguards.ts';
import type { PageEditor } from './editor.ts';
import { editor, find, findAll, need, record } from './dom.ts';
import { visiting } from './work.ts';

export interface NavigationHooks {
  /* Each list read the first time its section is shown, and the gate on the pull requests read again. */
  readonly loadCommits: () => void;
  readonly loadPulls: () => void;
  readonly refreshPullGate: () => void;
  readonly loadIssues: () => void;
  readonly loadReleases: () => void;
  readonly loadActions: () => void;
  /* The branch manager and the Time Machine, opened; the Time Machine as the layer it is when open. */
  readonly openBranchManager: () => void;
  readonly openTimeMachine: () => void;
  readonly timeMachine: { isOpen(): boolean; close(): void; tab(shift: boolean): boolean };
  /* The address written for the section shown; pushed as a new place when the reader chose it. */
  readonly saveRoute: (push?: boolean) => void;
}

export interface Navigation {
  readonly sections: Sections;
  readonly neural: LazyView<NeuralMap>;
  readonly sheet: Layer;
  readonly drawer: Layer;
  readonly palette: CommandPalette;
  /* The section shown, and another chosen. */
  readonly currentTab: () => string;
  readonly switchTab: (name: string) => void;
  /* Whether the page is laid out for a phone. */
  readonly narrow: () => boolean;
}

/* The page as the neural map reads it: the repository open, as a repository it can read, or none. */
const neuralPage = {
  get work(): NeuralWork | null { return isNeuralWork(state.work) ? state.work : null; },
  get me(): unknown { return state.me; },
  get settings(): { readonly motion?: boolean } { return state.settings; },
  get uiEpoch(): number { return state.uiEpoch; }
};

/* The current section is said, not only drawn: the tab and the phone's bar each carry it. */
function markCurrent(elements: readonly HTMLElement[], current: (element: HTMLElement) => boolean): void {
  for (const element of elements) {
    element.classList.toggle('active', current(element));
    if (current(element)) element.setAttribute('aria-current', 'page');
    else element.removeAttribute('aria-current');
  }
}

export function composeNavigation(shell: Shell, chrome: Chrome, reader: PageSession, home: Home, repository: Repository,
  security: Security, safeguarding: PageSafeguards, editing: PageEditor, hooks: NavigationHooks): Navigation {
  const { api } = shell.transport;
  const toast = (message: unknown, kind?: string): void => { shell.toast(message, kind === 'ok' || kind === 'err' ? kind : ''); };
  const { overlayOpen, openOverlay, closeOverlay } = shell.overlays;
  const narrow = (): boolean => window.matchMedia('(max-width:900px)').matches;

  /*
   * The Neural module is 60 KB, so it loads the first time its section is
   * shown, not on every visit. It is its own chunk of the build, which the
   * service worker precaches, so that first showing is instant and works
   * offline too.
   */
  const neural = createLazyView<NeuralMap>({
    load: () => import('../features/neural/neural-map.ts').then(module => module.createNeuralMap({
      state: neuralPage,
      api: (path, init) => api(path, init),
      toast: (message, kind) => toast(message, kind),
      exposureRuleLabel: rule => ruleLabel(rule),
      dispositionWords: DISPOSITION_WORDS,
      modal: request => shell.modal(request),
      securityScanFlow: () => safeguarding.securityScan.scan(),
      exportActivityFlow: () => safeguarding.exports.activity(),
      openFile: path => (path ? editing.openFile(path) : undefined),
      switchTab: tab => switchTab(tab),
      recoveryFlow: () => safeguarding.snapshotRecovery.recover(),
      openSafeguards: () => safeguarding.open(),
      setSafety: patch => security.safety.set(patch),
      stepUpApi: (action, scope, path, init, label) => shell.stepUp.send(action, scope, path, init, label),
      dlFile: (name, text, type) => security.download(name, text, type),
      currentTab: () => currentTab(),
      purgeLocalData: full => reader.purgeLocalData(full)
    })),
    wanted: () => currentTab() === 'neural',
    failed: () => toast('Neural module could not load', 'err')
  });

  /*
   * The workbench's sections (features/workbench/sections.ts): which is
   * shown, choosing another, each section's own place in a long list for its
   * repository and branch -- on a phone the document scrolls, not the pane --
   * and what each section does as it is shown or as another is.
   */
  const listed = (selector: string): boolean => Boolean(find(selector)?.children.length);
  const sections = createSections({
    sections: () => findAll('.tab').map(tab => ({ name: tab.dataset.tab ?? '', feature: tab.dataset.feature })),
    marked: () => find('.tab.active')?.dataset.tab ?? null,
    visiting: () => visiting(),
    visitorOnly: VISITOR_TABS,
    allowed: feature => reader.runCapabilityAction(feature, () => {}),
    place: () => {
      const work = record(state.work);
      return work ? `${String(work.owner)}/${String(work.repo)}@${String(work.branch)}` : '';
    },
    scroller: () => document.scrollingElement,
    ui: {
      show: name => {
        markCurrent(findAll('.tab'), tab => tab.dataset.tab === name);
        for (const pane of findAll('.tabpane')) pane.classList.toggle('active', pane.id === `tab-${name}`);
      },
      settle: name => {
        /*
         * The pane knows which section it holds, so chrome that belongs to
         * some sections and not others -- the repository trust bar is the
         * workbench's, and the Neural view carries the same reading in its
         * own header -- is decided by the stylesheet. The rail is repainted
         * here rather than by a press, so a section reached from the palette
         * marks it exactly as a press does.
         */
        const pane = find('.main-pane');
        if (pane) pane.dataset.tab = name;
        chrome.rail.paint('work');
        markCurrent(findAll('#bottomNav button'), button => button.dataset.nav === name);
      }
    },
    effects: [
      { name: 'commits', shown: () => { if (!listed('#commitList')) hooks.loadCommits(); } },
      { name: 'pulls', shown: () => { if (!listed('#prList')) hooks.loadPulls(); else hooks.refreshPullGate(); } },
      { name: 'issues', shown: () => { if (!listed('#issueList')) hooks.loadIssues(); } },
      { name: 'releases', shown: () => { if (!listed('#releaseList')) hooks.loadReleases(); } },
      { name: 'actions', shown: () => { if (!listed('#actionsList')) hooks.loadActions(); } },
      { name: 'governance', shown: () => { void security.governance.load(false); } },
      { name: 'exposure', shown: () => { void security.loadExposure(); }, left: () => security.exposure.stopPoll() },
      { name: 'audit', shown: () => security.audit.paint() },
      { name: 'safeguards', shown: () => { void safeguarding.render(); } },
      { name: 'neural', shown: () => neural.show(), left: () => neural.loaded()?.deactivate() },
      { name: 'editor', shown: () => { if (state.cm) setTimeout(() => editor(state.cm)?.refresh(), 30); } }
    ],
    saveRoute: push => hooks.saveRoute(push)
  });
  const currentTab = (): string => sections.current();
  function switchTab(name: string): void { sections.choose(name); }
  for (const tab of findAll('.tab')) tab.addEventListener('click', () => switchTab(tab.dataset.tab ?? ''));

  /*
   * The layers over the workbench (features/workbench/workbench-layers.ts):
   * the sheet of more actions, and on a phone the file drawer. Each takes
   * focus as it opens, keeps Tab inside while open, and gives focus back to
   * what opened it as it closes.
   */
  const sheet = createLayer({
    applies: () => true,
    ui: {
      isOpen: () => overlayOpen(need('#sheetScrim')),
      open: () => openOverlay(need('#sheetScrim')),
      close: () => closeOverlay(need('#sheetScrim')),
      first: () => findAll('#sheet .sheet-item').find(visibleStop) ?? find('#sheetClose'),
      stops: () => findAll('#sheet button').filter(visibleStop),
      ...focusWithin(() => need('#sheetScrim'))
    }
  });
  const drawer = createLayer({
    applies: () => narrow(),
    ui: {
      isOpen: () => need('#side').classList.contains('open'),
      open: () => { need('#side').classList.add('open'); openOverlay(need('#sideScrim')); },
      close: () => { need('#side').classList.remove('open'); closeOverlay(need('#sideScrim')); },
      first: () => find('#side'),
      stops: () => findAll('#side button, #side input, #side [tabindex="0"]').filter(visibleStop),
      ...focusWithin(() => need('#side'))
    }
  });
  need('#bottomNav').addEventListener('click', event => {
    const button = event.target instanceof Element ? event.target.closest<HTMLElement>('button') : null;
    if (!button) return;
    const nav = button.dataset.nav ?? '';
    if (nav === 'files') { drawer.open(); return; }
    if (nav === 'more') { sheet.open(); return; }
    switchTab(nav);
  });
  need('#sideScrim').addEventListener('click', () => drawer.close());
  need('#sheetScrim').addEventListener('click', event => { if (event.target === need('#sheetScrim')) sheet.close(); });
  find('#sheetClose')?.addEventListener('click', () => sheet.close());
  need('#sheet').addEventListener('click', event => {
    const item = event.target instanceof Element ? event.target.closest<HTMLElement>('.sheet-item') : null;
    if (!item) return;
    reader.runCapabilityAction(item.dataset.feature, () => {
      sheet.close();
      const act = item.dataset.act ?? '';
      if (['pulls', 'issues', 'releases', 'compare', 'actions', 'neural', 'governance', 'exposure', 'audit', 'safeguards'].includes(act)) switchTab(act);
      else if (act === 'site') security.siteCheck.show();
      else if (act === 'palette') void palette.open();
      else if (act === 'zip') repository.header.downloadZip();
      else if (act === 'branches') hooks.openBranchManager();
      else if (act === 'delrepo') void safeguarding.repositoryDeletion.remove();
      else if (act === 'theme') chrome.look.toggleTheme();
      else if (act === 'settings') void chrome.openSettings();
    });
  });
  /* Past the phone's width the drawer is no layer: one left open is put away. */
  window.addEventListener('resize', () => { if (!narrow()) { need('#side').classList.remove('open'); closeOverlay(need('#sideScrim')); } });

  /*
   * The palette's own commands (features/workbench/palette-commands.ts):
   * every destination and the actions a reader can name, each with the
   * capability that gates it.
   */
  const commands = paletteCommands({
    press: selector => need(selector).click(),
    switchTab: tab => switchTab(tab),
    openStagePanel: () => editing.staged.open(),
    downloadZip: () => repository.header.downloadZip(),
    openSettings: () => { void chrome.openSettings(); },
    openSafeguards: () => safeguarding.open(),
    snapshotFlow: () => { void safeguarding.snapshotRecovery.snapshot(); },
    securityScanFlow: () => { void safeguarding.securityScan.scan(); },
    exportActivityFlow: () => { void safeguarding.exports.activity(); },
    toggleTheme: () => chrome.look.toggleTheme(),
    openBranchManager: () => hooks.openBranchManager(),
    toggleStar: () => { void repository.header.toggleStar(); },
    openTimeMachine: () => hooks.openTimeMachine(),
    deleteRepoFlow: () => { void safeguarding.repositoryDeletion.remove(); }
  });
  /*
   * The command palette (features/workbench/command-palette.ts): the
   * commands above, the repository's files and the files opened lately,
   * chosen by keys or a press, and focus given back to what held it when it
   * first opened.
   */
  const palette = createCommandPalette({
    commands: () => commands,
    withheld: feature => CapabilityUI.withheld(feature),
    files: () => safeguarding.fileIndex.held(),
    loadFiles: () => safeguarding.fileIndex.load(),
    recents: () => editing.recents(),
    openFile: path => editing.openFile(path),
    runCapability: (feature, run) => reader.runCapabilityAction(feature, run),
    onWorkbench: () => chrome.pages.current() === 'work',
    later: (run, ms) => { setTimeout(run, ms); },
    ui: {
      isOpen: () => overlayOpen(need('#paletteScrim')),
      open: () => openOverlay(need('#paletteScrim')),
      close: () => closeOverlay(need('#paletteScrim')),
      anchor: from => anchorOverlayOrigin(need('#palette'), from),
      input: () => need<HTMLInputElement>('#paletteInput'),
      list: () => need('#paletteList'),
      row: () => document.createElement('div'),
      selected: () => findAll('#paletteList .pal-item'),
      applyCapabilities: host => { CapabilityUI.apply(host instanceof HTMLElement ? host : document); },
      active: () => document.activeElement,
      strayed: active => !active || active === document.body || need('#paletteScrim').contains(active instanceof Node ? active : null),
      returnable: (element): element is HTMLElement | SVGElement => element instanceof HTMLElement || element instanceof SVGElement
    }
  });
  need('#paletteBtn').addEventListener('click', () => { void palette.open(); });
  need('#paletteScrim').addEventListener('click', event => { if (event.target === need('#paletteScrim')) palette.close(); });

  /*
   * Neural and the workbench are views of an open repository rather than
   * places of their own, so the rail offers them as destinations and refuses
   * when there is no repository to show, instead of opening an empty one.
   */
  for (const item of findAll('.nv-rail-item')) {
    item.addEventListener('click', () => {
      const target = item.dataset.rail ?? '';
      chrome.rail.closeMenu();
      if (target === 'overview') { home.showOverview(); return; }
      if (target === 'repos') { void chrome.showPage('repos'); return; }
      if (target === 'findings') { security.findings.show(); return; }
      if (target === 'site') { security.siteCheck.openFromRail(); return; }
      /* A repository still opening is the one the tool is for: it lands there once it answers. */
      const opening = state.opening;
      if (!state.work && opening instanceof Promise) {
        const generation = repository.opener.generation();
        void opening.then(() => {
          if (generation !== repository.opener.generation() || !state.work) return;
          if (isRepositoryTool(target)) switchTab(target);
        });
        return;
      }
      if (!state.work) {
        if (pickTool(target)) void repository.picker.pick(target);
        else toast('Open a repository first.', 'err');
        return;
      }
      /* Governance and Safeguards belong to a repository's collaborators: with somebody else's open, they ask which of yours. */
      if (visiting() && VISITOR_TABS.has(target)) { void repository.picker.pick(target, { own: true }); return; }
      void chrome.showPage('work');
      if (isRepositoryTool(target)) switchTab(target);
      else chrome.rail.paint('work');
    });
  }
  const paletteInput = need<HTMLInputElement>('#paletteInput');
  paletteInput.addEventListener('input', () => palette.render(paletteInput.value));
  /* The arrow keys and Enter are the palette's; Escape is the page's, below, which closes the top layer and nothing beneath it. */
  paletteInput.addEventListener('keydown', event => { if (palette.key(event.key)) event.preventDefault(); });

  /*
   * The page's own keys (features/workbench/workbench-layers.ts): Ctrl+K,
   * Ctrl+F and Ctrl+S where they apply, Tab kept inside an open dialog or
   * layer, and Escape, which closes the top layer -- the dialog, drawn above
   * every layer, first -- and nothing beneath it.
   */
  const dialogStops = (): HTMLElement[] => findAll('#modal button:not([disabled]), #modal input:not([disabled]), #modal textarea:not([disabled]), #modal select:not([disabled]), #modal [tabindex]:not([tabindex="-1"])')
    .filter(element => !element.hidden && element.offsetParent !== null);
  const pageKeys = createPageKeys({
    screen: () => chrome.pages.current(),
    dialog: {
      isOpen: () => overlayOpen(need('#scrim')),
      tab: shift => keepTab(dialogStops(), document.activeElement, shift),
      close: () => shell.dialog.close(false)
    },
    layers: [
      { isOpen: () => overlayOpen(need('#paletteScrim')), close: () => palette.close() },
      { isOpen: () => overlayOpen(need('#stageScrim')), close: () => editing.staged.close() },
      { isOpen: () => hooks.timeMachine.isOpen(), close: () => hooks.timeMachine.close(), tab: shift => hooks.timeMachine.tab(shift) },
      sheet,
      drawer
    ],
    last: () => drawer.close(),
    toRepositories: () => { void chrome.showPage('repos'); },
    openPalette: () => { void palette.open(); },
    editing: () => { const file = record(state.file); return Boolean(file) && !file?.binary; },
    editorShown: () => currentTab() === 'editor',
    find: () => editing.findReplace.open(),
    stage: () => { const stage = need<HTMLButtonElement>('#stageFileBtn'); if (!stage.disabled) stage.click(); }
  });
  document.addEventListener('keydown', event => { if (pageKeys.press(event)) event.preventDefault(); });

  return Object.freeze({ sections, neural, sheet, drawer, palette, currentTab, switchTab, narrow });
}
