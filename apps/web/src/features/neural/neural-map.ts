/*
 * The neural map: the repository's topology -- who and what can reach it,
 * what changed, what is protected, what would be recovered -- drawn as groups
 * of nodes around the repository, read from the readings the map asks for
 * and kept current by the verified live stream.
 *
 * This is the composition. It holds the map's state (neural-map-state.ts)
 * and makes the graph of the readings and what the mode, the filters and the
 * search admit; and it makes and wires the map's parts: its reading
 * (neural-reading.ts), its actions (neural-actions.ts), its stage
 * (neural-stage.ts), its groups (neural-groups.ts), its panels
 * (neural-view.ts) and its canvas controls (neural-input.ts). The workbench
 * hands it what it needs of the page (NeuralWorkbench).
 */

import { probeSource } from '../../platform/probe.ts';
import { MODE_TYPES, addNode, addEdge, addEvent, buildGraph as buildNeuralGraph, type Mode } from './graph-model.ts';
import { dataGaps as gapsOf } from './graph-summary.ts';
import { createMapState, type NeuralMapState, type NeuralNode } from './neural-map-state.ts';
import type { NeuralContext, NeuralWorkbench } from './neural-context.ts';
import { createNeuralReading, type LiveStream, type MapData } from './neural-reading.ts';
import { createNeuralActions, type CardRequest, type NeuralReading } from './neural-actions.ts';
import { createNeuralStage } from './neural-stage.ts';
import { createNeuralGroups } from './neural-groups.ts';
import { createNeuralView } from './neural-view.ts';
import { bindNeuralCanvas } from './neural-input.ts';
import type { CardHandlers, LegendHandlers } from './NeuralPanels.tsx';
import { PRODUCT_SLUG } from '../../../../../packages/contracts/src/product.ts';

export interface NeuralMap {
  activate(): void;
  deactivate(): void;
  reset(): void;
  refresh(): Promise<void>;
  emergencyShield(): Promise<void>;
  injectDemo(initialFallback: boolean): void;
  readonly state: NeuralMapState;
}

export function createNeuralMap(page: NeuralWorkbench): NeuralMap {
  const { state } = page;
  const NVN = createMapState(performance.now());
  const toast = (message: string, kind?: string): void => { if (typeof page.toast === 'function') page.toast(message, kind); };
  const ctx = { map: NVN, page } as NeuralContext;

  /*
   * The graph of the readings is graph-model.ts's; where each node sits and
   * which one is selected stay the map's. A refresh keeps every node where it
   * was: only what changed moves, and the selection survives as long as its
   * node does.
   */
  function build(data: MapData): void {
    const work = state.work;
    const graph = buildNeuralGraph(data, {
      work: work as { readonly owner: unknown; readonly repo: unknown; readonly branch: unknown },
      me: state.me,
      now: Date.now(),
      ruleLabel: rule => (typeof page.exposureRuleLabel === 'function' ? page.exposureRuleLabel(rule) : String(rule || 'Credential')),
      dispositionWords: page.dispositionWords && typeof page.dispositionWords === 'object' ? page.dispositionWords as Record<string, string> : {}
    });
    const previous = new Map(NVN.nodes.map(n => [n.id, n]));
    for (const n of graph.nodes as NeuralNode[]) {
      const old = previous.get(n.id);
      if (old && old.x != null) { n.x = old.x; n.y = old.y; n.appear = old.appear; n.wasVisible = old.wasVisible; }
    }
    const selectedId = NVN.selected && NVN.selected.id;
    NVN.totals = graph.totals;
    NVN.nodes = graph.nodes as NeuralNode[];
    NVN.edges = graph.edges;
    NVN.events = graph.events;
    NVN.hover = null;
    NVN.selected = selectedId ? nodeById(selectedId) || null : null;
    if (!NVN.selected) ctx.view.closeCard();
    applyMode({ instant: !previous.size });
  }

  function applyMode(options: { readonly instant?: boolean } = {}): void {
    const allowed = (MODE_TYPES as Record<string, ReadonlySet<string>>)[NVN.mode] || MODE_TYPES.security;
    const q = NVN.search.trim().toLowerCase();
    for (const n of NVN.nodes) {
      n.match = !!q && (`${n.label} ${JSON.stringify(n.meta)}`).toLowerCase().includes(q);
      /* In scope is what the mode, the filters and the search admit; visible
       * is that less any group the reader has hidden from the sidebar. */
      n.inScope = allowed.has(n.type) && !!NVN.filters[n.severity || 'normal'] && (!q || n.match || n.type === 'repo');
      n.visible = n.inScope && (n.type === 'repo' || !NVN.hiddenGroups.has(n.type));
    }
    for (const e of NVN.edges) {
      const a = nodeById(e.source), b = nodeById(e.target);
      e.visible = !!(a && b && a.visible && b.visible && NVN.filters[e.severity || 'normal']);
    }
    if (NVN.selected && !NVN.selected.visible) ctx.view.selectNode(null);
    ctx.stage.layoutGraph({ instant: !!options.instant });
    ctx.view.renderLegend();
    ctx.view.updateVisibleCount();
    if (NVN.selected) ctx.view.renderCard(NVN.selected, false);
  }

  function nodeById(id: string): NeuralNode | undefined { return NVN.nodes.find(n => n.id === id); }
  function visibleNodes(): NeuralNode[] { return NVN.nodes.filter(n => n.visible); }
  /* What the map could not read whole (graph-summary.ts). */
  function dataGaps(data: MapData): readonly unknown[] { return gapsOf(data, !!NVN.catchUpError); }

  ctx.graph = { build, applyMode, nodeById, visibleNodes, dataGaps };

  /* What the panels do when the reader presses in them (NeuralPanels.tsx). */
  const CARD_HANDLERS: CardHandlers = Object.freeze({
    onClose() { ctx.view.selectNode(null); NVN.canvas?.focus({ preventScroll: true }); },
    onGoto(id: string) { const node = nodeById(id); if (node) ctx.view.selectNode(node, { fly: true, announce: true }); },
    onAction(action: CardRequest) { void actions.cardAction(action); }
  }) as CardHandlers;
  const LEGEND_HANDLERS: LegendHandlers = Object.freeze({
    onToggle(type: string) { ctx.groups.setGroupHidden(type, !NVN.hiddenGroups.has(type)); },
    onTool(action: string) {
      if (action === 'show') ctx.groups.showAllGroups();
      else if (action === 'reset-layout') ctx.groups.resetPlacements();
      else ctx.groups.setAllGroupsOpen(action === 'open');
    },
    /* A hidden group's name brings it back, lit. */
    onGroup(type: string) { if (NVN.hiddenGroups.has(type)) ctx.groups.setGroupHidden(type, false); ctx.groups.focusGroup(type); }
  }) as LegendHandlers;

  ctx.groups = createNeuralGroups(ctx, () => localStorage);
  ctx.view = createNeuralView(ctx, { card: CARD_HANDLERS, legend: LEGEND_HANDLERS });
  ctx.stage = createNeuralStage(ctx, { bindControls() { bindUI(); bindNeuralCanvas(ctx); } });
  const { stage, view } = ctx;

  /*
   * What the map reads of the repository it shows, and how it stays current
   * (neural-reading.ts): it shares the map's state, and tells the map what to
   * draw at each turn of a reading.
   */
  const reading = createNeuralReading({
    map: NVN,
    state,
    api: (path, init) => page.api(path, init),
    stream: path => (typeof EventSource === 'undefined' ? null : new EventSource(path) as unknown as LiveStream),
    later: (run, ms) => setTimeout(run, ms),
    cancelLater: handle => clearTimeout(handle as ReturnType<typeof setTimeout>),
    storage: () => localStorage,
    purge: full => page.purgeLocalData(full),
    reload: () => location.reload(),
    toast,
    log: { error: (...args) => console.error(...args), warn: (...args) => console.warn(...args) },
    clock: () => new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    view: {
      forget() {
        NVN.nodes = []; NVN.edges = []; NVN.events = [];
        NVN.totals = {};
        NVN.selected = null; NVN.hover = null;
        /* A search was for the last repository's names; left, it would filter the next map down to its hub. */
        NVN.search = '';
        const search = document.getElementById('neuralSearch') as HTMLInputElement | null;
        if (search) search.value = '';
        NVN.timelineIndex = -1;
        NVN.userCamera = false;
        NVN.emergency = false;
        document.body.classList.remove('neural-emergency-active');
        view.closeCard();
        for (const id of ['neuralRiskScore', 'neuralSignalCount', 'neuralProtectedCount', 'neuralRecoveryState']) {
          const el = document.getElementById(id);
          if (!el) continue;
          el.textContent = '\u2014';
          const card = el.closest<HTMLElement>('.neural-kpi');
          if (card) delete card.dataset.level;
        }
        for (const id of ['neuralRiskHint', 'neuralRecoveryHint', 'neuralLastSync']) {
          const el = document.getElementById(id);
          if (el) el.textContent = '';
        }
        view.renderLegend();
        view.updateVisibleCount();
        view.updateTimeline(true);
      },
      /* The full-stage "Mapping..." cover is for a first reading only: a refresh keeps the graph up and says it is syncing. */
      reading(refreshing) {
        const loading = document.getElementById('neuralLoading');
        const empty = document.getElementById('neuralEmpty');
        if (loading) loading.hidden = refreshing;
        if (empty) empty.hidden = true;
      },
      resumed() { stage.resize(); view.renderInspector(NVN.selected); },
      recount() { view.updateVisibleCount(); },
      built() { build(NVN.data as MapData); },
      drawn(refreshing) {
        NVN.demo = false;
        view.updateSummary();
        view.updateTimeline(true);
        /* A refresh leaves the camera where the reader put it; it re-frames only a graph the reader has not moved. */
        if (!refreshing) stage.fitGraph(false);
        else if (!NVN.userCamera) stage.fitGraph(true);
      },
      settled() {
        const loading = document.getElementById('neuralLoading');
        const empty = document.getElementById('neuralEmpty');
        if (loading) loading.hidden = true;
        if (empty) empty.hidden = !!NVN.nodes.length;
        stage.resize();
        view.settleStream();
      },
      caughtUp() { build(NVN.data as MapData); view.updateSummary(); view.updateTimeline(true); },
      behind() { view.updateSummary(); view.updateVisibleCount(); },
      setStream: (label, live) => view.setStream(label, live),
      streamLabel: () => view.streamLabel(),
      gaps: data => dataGaps(data),
      synced(text) { const sync = document.getElementById('neuralLastSync'); if (sync) sync.textContent = text; }
    }
  });

  /*
   * What the map does to the repository it shows (neural-actions.ts): each
   * through the workbench's own calls, the map read again after.
   */
  const actions = createNeuralActions({
    state,
    reading: () => NVN.data as unknown as NeuralReading | null,
    api: (path, init) => page.api(path, init),
    stepUp: (action, scope, path, init, label) => page.stepUpApi(action, scope, path, init, label),
    setSafety: patch => page.setSafety(patch),
    modal: request => page.modal(request),
    toast: (message, kind) => toast(message, kind),
    find: id => document.getElementById(id),
    mark: (name, on) => document.body.classList.toggle(name, on),
    storage: () => localStorage,
    download: (name, text, type) => { if (typeof page.dlFile !== 'function') throw new Error('Download unavailable'); page.dlFile(name, text, type); },
    purge: full => page.purgeLocalData(full),
    reload: () => location.reload(),
    now: () => Date.now(),
    iso: () => new Date().toISOString(),
    load: force => reading.load(force),
    closeLiveStream: () => reading.closeStream(),
    setStream: (label, live) => view.setStream(label, live),
    openFile: path => { if (typeof page.openFile === 'function') page.openFile(path); },
    switchTab: tab => page.switchTab(tab),
    securityScan: () => { if (typeof page.securityScanFlow === 'function') page.securityScanFlow(); },
    recovery: () => { if (typeof page.recoveryFlow === 'function') page.recoveryFlow(); },
    safeguards: () => { if (typeof page.openSafeguards === 'function') page.openSafeguards(); },
    stageExpanded: () => stage.stageExpanded(),
    collapseStage: () => stage.setStageExpanded(false),
    explain: () => view.explainFromSelected(),
    open: url => window.open(url, '_blank', 'noopener')
  });

  function bindUI(): void {
    document.getElementById('neuralModeList')?.addEventListener('click', e => {
      const b = (e.target as Element).closest<HTMLElement>('[data-neural-mode]'); if (!b) return;
      NVN.mode = b.dataset.neuralMode as Mode;
      document.querySelectorAll('[data-neural-mode]').forEach(x => x.classList.toggle('active', x === b));
      /* On a narrow screen the panel covers most of the graph, so choosing a
       * mode gets out of the way to show its result. */
      if (stage.panelOpen() && !window.matchMedia('(min-width: 900px)').matches) stage.setPanelOpen(false);
      applyMode(); stage.fitGraph(true);
    });
    document.querySelectorAll<HTMLInputElement>('[data-neural-filter]').forEach(cb => cb.addEventListener('change', () => { NVN.filters[cb.dataset.neuralFilter as string] = cb.checked; applyMode(); }));
    document.getElementById('neuralSearch')?.addEventListener('input', e => {
      NVN.search = (e.target as HTMLInputElement).value; applyMode();
      /* The hub stays in view while searching, as the anchor; the first
       * match is what gets selected. */
      const matches = visibleNodes().filter(n => n.match);
      if (NVN.search && matches.length) view.selectNode(matches[0] as NeuralNode, { fly: true }); else if (!NVN.search) stage.fitGraph(true);
    });
    document.getElementById('neuralLiveBtn')?.addEventListener('click', () => actions.liveConnection());
    document.getElementById('neuralRefreshBtn')?.addEventListener('click', () => reading.load(true));
    document.getElementById('neuralFitBtn')?.addEventListener('click', () => stage.fitGraph(true));
    document.getElementById('neuralResetLayout')?.addEventListener('click', () => ctx.groups.resetPlacements());
    stage.wireStageExpansion();
    document.getElementById('neuralPlayBtn')?.addEventListener('click', togglePause);
    document.getElementById('neuralExplainBtn')?.addEventListener('click', () => view.explainFromSelected());
    document.getElementById('neuralDemoBtn')?.addEventListener('click', () => injectDemo(false));
    document.getElementById('neuralEmergencyBtn')?.addEventListener('click', () => actions.emergencyShield());
    document.getElementById('neuralReadOnlyBtn')?.addEventListener('click', () => actions.toggleReadOnly());
    document.getElementById('neuralSnapshotBtn')?.addEventListener('click', async () => { await actions.captureSnapshot(false); await reading.load(true); });
    document.getElementById('neuralSecurityScanBtn')?.addEventListener('click', () => typeof page.securityScanFlow === 'function' && page.securityScanFlow());
    document.getElementById('neuralExportBtn')?.addEventListener('click', () => typeof page.exportActivityFlow === 'function' && page.exportActivityFlow());
    document.getElementById('neuralTimeline')?.addEventListener('input', e => view.setTimeline(+(e.target as HTMLInputElement).value));
    document.getElementById('neuralPrevEvent')?.addEventListener('click', () => view.setTimeline(Math.max(0, NVN.timelineIndex - 1)));
    document.getElementById('neuralNextEvent')?.addEventListener('click', () => view.setTimeline(Math.min(NVN.events.length - 1, NVN.timelineIndex + 1)));
    /* Escape closes an open card from anywhere on the page -- the card may be
     * a sheet appended to the body, far from the canvas that has focus rules
     * of its own. It runs before the enlarged stage's own Escape, so one press
     * closes the card and the next leaves the enlargement. A dialog opened
     * over the graph keeps Escape for itself. */
    document.addEventListener('keydown', event => {
      if (event.key !== 'Escape' || !NVN.selected) return;
      const open = document.getElementById('neuralCard');
      if (!open || open.hidden || document.querySelector('.scrim:not([hidden])')) return;
      event.preventDefault(); event.stopPropagation();
      const hadFocus = open.contains(document.activeElement);
      view.selectNode(null);
      if (hadFocus) NVN.canvas?.focus({ preventScroll: true });
    }, true);
    document.getElementById('neuralZoomInBtn')?.addEventListener('click', () => stage.zoomBy(1.25));
    document.getElementById('neuralZoomOutBtn')?.addEventListener('click', () => stage.zoomBy(1 / 1.25));
  }

  function togglePause(): void {
    NVN.paused = !NVN.paused;
    const b = document.getElementById('neuralPlayBtn'); if (b) b.innerHTML = NVN.paused
      /* nt-filled: these two are solid shapes, and the tool stylesheet strokes
       * every other icon. Rebuilding this markup without the class is how the
       * play control would quietly become an outline after the first toggle. */
      ? '<svg class="nt-filled" width="14" height="14" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 4l13 8-13 8z" fill="currentColor" stroke="none"/></svg>'
      : '<svg class="nt-filled" width="14" height="14" viewBox="0 0 24 24" aria-hidden="true"><path d="M8 4h3v16H8zM13 4h3v16h-3z" fill="currentColor" stroke="none"/></svg>';
    view.pauseChanged();
  }

  /* A demonstration incident over the map, or in place of one: no repository is changed. */
  function injectDemo(initialFallback: boolean): void {
    if (!NVN.nodes.length || initialFallback) {
      NVN.data = { safety: { readOnly: false, freezeSync: false, protected: {} }, refs: { refs: [], tags: [] }, activity: { commits: [], pulls: [], issues: [], releases: [] }, deps: { scanned: 0, vulnerable: [], details: {}, sources: [], dependabot: { alerts: [] } }, actions: [], sessions: { sessions: [] }, scanner: { builtin: { available: true }, yara: { configured: false, required: false } }, storedSnapshot: null, errors: [] } as unknown as MapData;
      const map = new Map();
      const edges: typeof NVN.edges = [], events: typeof NVN.events = [];
      addNode(map, 'repo:current', 'repo', state.work ? `${state.work.owner}/${state.work.repo}` : `${PRODUCT_SLUG}/demo`, { description: 'Demonstration repository topology.' });
      addNode(map, 'user:current', 'user', (state.me && (state.me as { login?: string }).login) || 'Operator', { description: 'Demonstration identity.' });
      addEdge(edges, 'user:current', 'repo:current', 'authenticated access');
      NVN.nodes = [...map.values()]; NVN.edges = edges; NVN.events = events;
    }
    const map = new Map(NVN.nodes.map(n => [n.id, n]));
    addNode(map, 'demo:session', 'session', 'Unrecognized session', { ip: '203.0.113.42', device: 'Unknown browser', description: 'Demonstration signal only \u2014 not a real session.' }, 'critical');
    addNode(map, 'demo:file', 'protected', '.github/workflows/deploy.yml', { path: '.github/workflows/deploy.yml', description: 'Demonstration protected workflow modification.' }, 'critical');
    addNode(map, 'demo:workflow', 'workflow', 'Production deploy', { status: 'in_progress', event: 'push', description: 'Demonstration workflow triggered by the protected-file change.' }, 'critical');
    addNode(map, 'demo:external', 'external', 'External production target', { destination: 'production', description: 'Demonstration external deployment destination.' }, 'critical');
    addEdge(NVN.edges, 'user:current', 'demo:session', 'opened suspicious session', 'critical');
    addEdge(NVN.edges, 'demo:session', 'repo:current', 'accessed repository', 'critical');
    addEdge(NVN.edges, 'repo:current', 'demo:file', 'modified protected asset', 'critical');
    addEdge(NVN.edges, 'demo:file', 'demo:workflow', 'triggered workflow', 'critical');
    addEdge(NVN.edges, 'demo:workflow', 'demo:external', 'deployed to', 'critical');
    NVN.nodes = [...map.values()] as NeuralNode[];
    const t = Date.now();
    addEvent(NVN.events, 'demo', 'Unrecognized session', 'Demonstration incident injected', t - 5000, 'demo:session', '', 'critical');
    addEvent(NVN.events, 'demo', 'Protected workflow modified', '.github/workflows/deploy.yml', t - 3500, 'demo:file', '', 'critical');
    addEvent(NVN.events, 'demo', 'Production workflow triggered', 'Deployment path activated', t - 2000, 'demo:workflow', '', 'critical');
    addEvent(NVN.events, 'demo', 'External target contacted', 'Demonstration propagation path', t - 500, 'demo:external', '', 'critical');
    NVN.events.sort((a, b) => new Date(a.time).getTime() - new Date(b.time).getTime());
    NVN.demo = true; NVN.mode = 'security';
    document.querySelectorAll<HTMLElement>('[data-neural-mode]').forEach(x => x.classList.toggle('active', x.dataset.neuralMode === 'security'));
    applyMode(); view.updateTimeline(true); stage.fitGraph(true);
    const sync = document.getElementById('neuralLastSync'); if (sync) sync.textContent = 'Demonstration incident \u00b7 no provider changes';
    if (!initialFallback) toast('Demonstration incident injected \u2014 no repository was changed', 'ok');
  }

  function activate(): void {
    stage.setup();
    NVN.active = true;
    stage.startLoop();
    try {
      if (matchMedia('(pointer:coarse)').matches && !localStorage.getItem('nv_neural_hint')) {
        localStorage.setItem('nv_neural_hint', '1');
        toast('Two fingers zoom and move the graph \u00b7 double-tap to fit', 'ok');
      }
    } catch { /* storage refused: the hint is shown another time */ }
    stage.resize();
    void reading.load(false);
    clearInterval(NVN.refreshTimer || undefined);
    NVN.refreshTimer = setInterval(() => {
      if (NVN.active && !NVN.paused && document.visibilityState === 'visible' && typeof page.currentTab === 'function' && page.currentTab() === 'neural') void reading.load(true);
    }, 120000);
  }
  /* Leaving the destination while enlarged would leave a fixed overlay and a locked page behind it. */
  function collapseStageOnLeave(): void {
    if (stage.stageExpanded()) stage.setStageExpanded(false);
  }

  function deactivate(): void {
    NVN.active = false;
    reading.cancel();
    collapseStageOnLeave();
    /* The card goes with the map. On a phone it is a sheet on the page's own
     * body, which no screen hides, so it stayed over the next one. The node
     * stays chosen, and coming back shows its card again. */
    view.closeCard();
    stage.stopLoop();
    clearInterval(NVN.refreshTimer || undefined);
    NVN.refreshTimer = 0;
    reading.closeStream();
  }

  document.addEventListener('visibilitychange', () => {
    NVN.active = document.visibilityState === 'visible' && typeof page.currentTab === 'function' && page.currentTab() === 'neural';
    if (NVN.active) { stage.startLoop(); void reading.load(false); }
    else { stage.stopLoop(); reading.closeStream(); reading.cancel(); }
  });
  window.addEventListener('resize', () => stage.resize());
  /* What the browser suite may read of the graph: copies, and only under the test harness. */
  probeSource('neural', () => NVN);
  return {
    activate, deactivate, reset: () => reading.reset(), refresh: () => reading.load(true),
    emergencyShield: () => actions.emergencyShield(), injectDemo, state: NVN
  };
}
