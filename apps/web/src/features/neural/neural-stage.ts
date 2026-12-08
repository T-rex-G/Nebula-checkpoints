/*
 * The neural map's stage: its three canvases and their size, the layout of
 * the graph on them, the frame loop that draws it, the camera, and the
 * enlarged view.
 *
 * Drawing is two canvases over a third. The graph canvas holds everything
 * that only changes when the reader does something -- the panels, the
 * strands, the nodes, the hub. It is redrawn while something moves and once
 * when it settles, and then left alone. The effects canvas above it (it takes
 * no pointer events) holds what really animates: the signals on the strands,
 * the breathing ring of a critical node, the hub's turning arcs, the
 * relationship dashes and the card's leader line. A resting graph therefore
 * redraws only a few dozen small sprites, at half rate; paused, hidden, or
 * scrolled out of view it draws nothing. The field below both is the ground
 * (graph-field.ts), with its own clock.
 *
 * Enlarging is done in CSS rather than through the Fullscreen API, because
 * element fullscreen does not exist on iOS Safari. The rail of modes and
 * filters is moved into the enlarged stage rather than duplicated in it, so
 * one set of controls keeps one set of listeners.
 */

import type { NeuralContext, NeuralStage } from './neural-context.ts';
import type { NeuralNode } from './neural-map-state.ts';
import { layoutAspect, layoutModeOf, worldRadius, placeGraph, layoutBounds } from './graph-layout.ts';
import { PALETTE, type Palette } from './graph-paint.ts';
import { worldToScreen as sceneToScreen, screenToWorld as sceneToWorld, worldSpace, screenSpace, worldView, focusSets, type Box, type Point } from './graph-scene.ts';
import { drawField as paintField, addRipple } from './graph-field.ts';
import { drawStatic, drawAnimated, drawMinimap as paintMinimap, overflows, forgetFittedText } from './graph-renderer.ts';
import { FIT, DEFAULT_INSETS, stageInsets, zoomAround, zoomStep, frameBox, type Insets } from './graph-camera.ts';
import { easeNodes, easeCamera } from './graph-motion.ts';

/* What the stage asks the composition to bind once its canvases are found. */
export interface StageHooks { bindControls(): void }

const clamp = (v: number, a: number, b: number): number => Math.max(a, Math.min(b, v));

export function createNeuralStage(ctx: NeuralContext, hooks: StageHooks): NeuralStage {
  const NVN = ctx.map;
  const { state } = ctx.page;
  const element = (id: string): HTMLElement | null => document.getElementById(id);

  function setup(): void {
    if (NVN.canvas) return;
    NVN.canvas = element('neuralCanvas') as HTMLCanvasElement | null;
    if (!NVN.canvas) return;
    NVN.ctx = NVN.canvas.getContext('2d', { alpha: true });
    NVN.fx = element('neuralFx') as HTMLCanvasElement | null;
    NVN.fxCtx = NVN.fx ? NVN.fx.getContext('2d', { alpha: true }) : null;
    NVN.field = element('neuralField') as HTMLCanvasElement | null;
    NVN.fieldCtx = NVN.field ? NVN.field.getContext('2d', { alpha: true }) : null;
    hooks.bindControls();
    NVN.resizeObserver = new ResizeObserver(() => resize());
    const stage = element('neuralStage');
    if (stage) NVN.resizeObserver.observe(stage);
    /* The top row is watched too: its status taking another line moves where a message may start. */
    const top = stageTop();
    if (top) NVN.resizeObserver.observe(top);
    /* Scrolled out of view, the graph stops drawing until it comes back. */
    if (stage && typeof IntersectionObserver === 'function') {
      NVN.viewObserver = new IntersectionObserver(entries => {
        NVN.onScreen = entries.some(entry => entry.isIntersecting);
        if (NVN.onScreen) startLoop();
      });
      NVN.viewObserver.observe(stage);
    }
    /* Labels were measured in the fallback font until the web fonts arrived. */
    if (document.fonts && typeof document.fonts.ready?.then === 'function') document.fonts.ready.then(() => { forgetFittedText(); invalidate(); }).catch(() => {});
    ctx.groups.loadHiddenGroups();
    bindMinimap();
    bindLight();
    resize();
  }

  /* The stage's light follows the pointer: one style write a frame at most,
   * on an element with no children, and none at all with motion off. */
  function bindLight(): void {
    const stage = element('neuralStage');
    const light = element('neuralLight');
    if (!stage || !light) return;
    let frame = 0;
    let at: PointerEvent | null = null;
    stage.addEventListener('pointermove', e => {
      if (!state.settings.motion) return;
      at = e;
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        const r = stage.getBoundingClientRect();
        const pointer = at as PointerEvent;
        light.style.setProperty('--nv-mx', `${Math.round(pointer.clientX - r.left)}px`);
        light.style.setProperty('--nv-my', `${Math.round(pointer.clientY - r.top)}px`);
      });
    }, { passive: true });
    stage.addEventListener('pointerleave', () => {
      light.style.removeProperty('--nv-mx');
      light.style.removeProperty('--nv-my');
    });
  }

  /*
   * On a desktop the Neural tab scrolls inside its own pane. A stage taller
   * than that pane could never be seen whole: the reader scrolled the pane to
   * see the bottom of a graph whose top had just left. The stage is sized to
   * the pane instead (within the design's 420 to 860 pixels), so scrolling to
   * it shows all of it. Where the page itself scrolls -- a phone -- the
   * stylesheet's own height stands.
   */
  function fitStageHeight(): void {
    const pane = element('tab-neural');
    const workspace = document.querySelector<HTMLElement>('.neural-workspace');
    if (!pane || !workspace || !pane.clientHeight) return;
    const scrolls = /(auto|scroll)/.test(getComputedStyle(pane).overflowY);
    if (!scrolls || stageExpanded()) { workspace.style.removeProperty('--neural-stage-h'); return; }
    const height = Math.round(clamp(pane.clientHeight - 20, 420, 860));
    if (workspace.style.getPropertyValue('--neural-stage-h') !== `${height}px`) workspace.style.setProperty('--neural-stage-h', `${height}px`);
  }

  /*
   * In the full view on a phone a message comes down under the stage's top
   * row (the stylesheet's .toast-stack rule). Where that row ends depends on
   * what its status says and on the type it is set in, so the row's end is
   * measured and given to the page; back on the page nothing is given.
   */
  function stageTop(): HTMLElement | null {
    return document.querySelector<HTMLElement>('#neuralStage .neural-stage-top');
  }
  function placeMessages(): void {
    const top = stageExpanded() ? stageTop() : null;
    const end = top ? Math.ceil(top.getBoundingClientRect().bottom) : 0;
    if (end > 0) document.body.style.setProperty('--neural-top-end', `${end}px`);
    else document.body.style.removeProperty('--neural-top-end');
  }

  function resize(): void {
    if (!NVN.canvas) return;
    fitStageHeight();
    placeMessages();
    const rect = NVN.canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    NVN.dpr = Math.min(window.devicePixelRatio || 1, 2);
    const resized = Math.abs(rect.width - NVN.width) > 1 || Math.abs(rect.height - NVN.height) > 1;
    NVN.width = rect.width; NVN.height = rect.height;
    NVN.insets = null;
    const w = Math.round(rect.width * NVN.dpr), h = Math.round(rect.height * NVN.dpr);
    if (NVN.canvas.width !== w || NVN.canvas.height !== h) { NVN.canvas.width = w; NVN.canvas.height = h; NVN.staticKey = ''; }
    if (NVN.fx && (NVN.fx.width !== w || NVN.fx.height !== h)) { NVN.fx.width = w; NVN.fx.height = h; }
    if (NVN.field && (NVN.field.width !== w || NVN.field.height !== h)) { NVN.field.width = w; NVN.field.height = h; NVN.fieldState.sig = ''; }
    if (NVN.fitPending) fitGraph(false);
    /* A rotation or a resize that changes the stage's shape re-lays the
     * graph for it -- including every time the shape crosses from wide to
     * tall, however small the change. */
    const nextMode = layoutModeOf(stageAspect());
    if (NVN.nodes.length && NVN.layoutAspectUsed && (nextMode !== NVN.layoutMode || Math.abs(stageAspect() - NVN.layoutAspectUsed) > .2)) {
      clearTimeout(NVN.reshapeTimer);
      NVN.reshapeTimer = setTimeout(() => { layoutGraph(); ctx.view.renderLegend(); fitGraph(true); }, 120);
    } else if (resized && NVN.nodes.length && !NVN.userCamera && !NVN.fitPending) {
      /* Any other change of size -- a window dragged wider, the browser's
       * bars coming and going, a split screen -- re-frames the graph for the
       * room it now has, unless the reader has moved it themselves. */
      clearTimeout(NVN.refitTimer);
      NVN.refitTimer = setTimeout(() => { if (!NVN.userCamera) fitGraph(true); }, 90);
    }
    /* Whether the stage is on screen is re-read here rather than left to the
     * observer alone: during a phone's rotation the observer can report the
     * stage gone and not report it back. */
    const onScreen = stageExpanded() || (rect.bottom > 0 && rect.top < (window.innerHeight || 0) && rect.right > 0 && rect.left < (window.innerWidth || 0));
    NVN.onScreen = onScreen;
    NVN.staticKey = '';
    invalidate();
    if (onScreen) startLoop();
  }

  /*
   * The layout (graph-layout.ts) decides where each panel stands and where
   * each node belongs; the map hands it what the reader has opened, paged and
   * moved, and keeps what it answers. Positions are targets: the frame loop
   * eases every node toward its row, so changing mode, filtering, searching or
   * opening a group moves the graph instead of cutting to a new one.
   */
  function stageAspect(): number { return layoutAspect(NVN.width, NVN.height); }
  function nodeRadius(node: NeuralNode): number { return worldRadius(node) * NVN.zoom; }

  function layoutGraph(options: { readonly instant?: boolean } = {}): void {
    const expanded = NVN.expandedGroups || (NVN.expandedGroups = new Set());
    const aspect = stageAspect();
    NVN.layoutAspectUsed = aspect;
    /* Set before the placements are read: they are kept for each mode. */
    NVN.layoutMode = layoutModeOf(aspect);
    const layout = placeGraph({ nodes: NVN.nodes, expanded, pages: NVN.groupPages, totals: NVN.totals || {}, aspect, placed: ctx.groups.savedPlacements() as Parameters<typeof placeGraph>[0]['placed'] });
    for (const [type, page] of layout.pages) NVN.groupPages.set(type, page);
    for (const [n, target] of layout.targets) { const node = n as NeuralNode; node.tx = target.x; node.ty = target.y; node.folded = target.folded; }
    NVN.panelByType = layout.byType as Map<string, typeof NVN.panels[number]>;
    NVN.panels = layout.panels as typeof NVN.panels;
    invalidate();
    const snap = options.instant || !state.settings.motion;
    for (const n of NVN.nodes) {
      if (!n.visible) continue;
      /* A node arriving in this mode grows out of the hub it belongs to. */
      if (snap || !n.wasVisible) {
        if (snap) { n.x = n.tx as number; n.y = n.ty as number; } else { n.x = 0; n.y = 0; }
        n.appear = snap ? 1 : 0;
      }
    }
    for (const n of NVN.nodes) n.wasVisible = n.visible;
  }

  /*
   * The minimap: the whole topology in miniature, with the part on screen
   * outlined. It appears only when the graph is larger than the stage, and a
   * press or drag on it moves the stage there.
   */
  function drawMinimap(colors: Palette): void {
    const mini = NVN.minimap;
    if (!mini) return;
    const W = NVN.width, H = NVN.height;
    /* A short stage -- a phone held sideways -- keeps the minimap for the full
     * view, where it is drawn smaller; on the page it would cover half the
     * graph it maps. */
    const room = H >= 440 || (H >= 300 && stageExpanded());
    const show = overflows(NVN) && W >= 600 && room && (NVN.panels || []).length > 0 && !(NVN.selected && ctx.view.cardDocked());
    if (mini.hidden === show) mini.hidden = !show;
    if (!show) { NVN.miniKey = ''; return; }
    const key = `${NVN.frameKeyStatic}|${W}|${H}`;
    if (key === NVN.miniKey) return;
    NVN.miniKey = key;
    const cw = mini.clientWidth || 156, ch = mini.clientHeight || 108, dpr = NVN.dpr;
    if (mini.width !== Math.round(cw * dpr) || mini.height !== Math.round(ch * dpr)) { mini.width = Math.round(cw * dpr); mini.height = Math.round(ch * dpr); }
    NVN.miniMap = paintMinimap(mini.getContext('2d') as CanvasRenderingContext2D, NVN, colors, cw, ch);
  }
  function bindMinimap(): void {
    const mini = element('neuralMinimap') as HTMLCanvasElement | null;
    if (!mini) return;
    NVN.minimap = mini;
    let dragging = false;
    const moveTo = (e: PointerEvent): void => {
      const map = NVN.miniMap;
      if (!map) return;
      const r = mini.getBoundingClientRect();
      const wx = (e.clientX - r.left - map.ox) / map.scale, wy = (e.clientY - r.top - map.oy) / map.scale;
      NVN.camTarget = null; NVN.userCamera = true;
      NVN.panX = -wx * NVN.zoom; NVN.panY = -wy * NVN.zoom;
    };
    mini.addEventListener('pointerdown', e => { dragging = true; mini.setPointerCapture(e.pointerId); moveTo(e); e.preventDefault(); });
    mini.addEventListener('pointermove', e => { if (dragging) moveTo(e); });
    const end = (e: PointerEvent): void => { dragging = false; try { mini.releasePointerCapture(e.pointerId); } catch { /* not captured */ } };
    mini.addEventListener('pointerup', end); mini.addEventListener('pointercancel', end);
  }

  function worldToScreen(x: number, y: number): Point { return sceneToScreen(NVN, x, y); }
  function screenToWorld(x: number, y: number): Point { return sceneToWorld(NVN, x, y); }

  function animate(now: number = performance.now()): void {
    /* The loop owns its own life: when the panel is not visible it ends rather
       than idling at 60fps for the rest of the session. Scrolled out of view
       counts as not visible. */
    if (!NVN.active || !NVN.ctx || !NVN.canvas || !NVN.onScreen || document.visibilityState !== 'visible') { NVN.raf = 0; return; }
    NVN.raf = requestAnimationFrame(animate);
    const dt = Math.min(40, now - NVN.lastFrame); NVN.lastFrame = now;
    draw(now, dt);
  }
  /* Something the static layer draws has changed: redraw it on the next frame. */
  function invalidate(): void { NVN.version++; }
  function startLoop(): void {
    if (NVN.raf || !NVN.active || !NVN.onScreen || document.visibilityState !== 'visible') return;
    NVN.lastFrame = performance.now();
    NVN.raf = requestAnimationFrame(animate);
  }
  function stopLoop(): void {
    if (NVN.raf) cancelAnimationFrame(NVN.raf);
    NVN.raf = 0;
  }

  /* Eases nodes toward their targets and the camera toward where it was sent (graph-motion.ts). */
  function integrate(dt: number): boolean {
    const motion = !!state.settings.motion;
    let moving = easeNodes(NVN.nodes as Parameters<typeof easeNodes>[0], dt, motion);
    const cam = NVN.camTarget;
    if (cam) {
      moving = true;
      if (easeCamera(NVN, cam, dt, motion)) NVN.camTarget = null;
    }
    return moving;
  }

  function staticKey(): string {
    return [NVN.width, NVN.height, NVN.dpr, NVN.zoom.toFixed(4), NVN.panX.toFixed(2), NVN.panY.toFixed(2),
      NVN.version, NVN.hover ? NVN.hover.id : '', NVN.selected ? NVN.selected.id : '',
      NVN.focusGroup || '', NVN.highlightNodes.size, state.settings.motion ? 1 : 0].join('|');
  }
  function draw(now: number, dt = 16): void {
    const context = NVN.ctx as CanvasRenderingContext2D;
    /* Before the stage has a size there is nothing to draw into. */
    if (!NVN.width || !NVN.height) return;
    const moving = integrate(dt);
    const colors = PALETTE;
    const key = staticKey();
    const animated = !!state.settings.motion && !NVN.paused;
    const dirty = !NVN.fxCtx || moving || NVN.panning || !!NVN.draggingPanel || key !== NVN.staticKey;
    NVN.interacting = moving || NVN.panning || !!NVN.draggingPanel;
    /* The ground keeps its own clock: it redraws when the camera or the layout
     * changes or while its light or a ripple moves, and not otherwise. */
    if (NVN.fieldCtx) paintField(NVN.fieldCtx, NVN, NVN.fieldState, colors, now, dt, fieldMotion());
    /* Nothing moved and nothing animates: the last frame is still right. */
    if (!dirty && !animated && NVN.frameKey === key) return;
    /* At rest, the signals run at half rate. */
    if (!dirty && animated && now - NVN.lastDraw < 31) return;
    NVN.lastDraw = now;
    const focus = focusSets(NVN);
    const hub = NVN.nodes.find(n => n.type === 'repo' && n.visible);
    const view = worldView(NVN);
    if (dirty) {
      screenSpace(context, NVN);
      context.clearRect(0, 0, NVN.width, NVN.height);
      drawStatic(context, NVN, colors, focus, hub, view, !NVN.fieldCtx);
      NVN.staticKey = NVN.interacting ? '' : key;
      NVN.frames = (NVN.frames || 0) + 1;
    }
    /* While the graph moves it is redrawn every frame anyway, so the effects
     * go onto the same canvas and the effects canvas steps out: one layer to
     * composite instead of two. */
    const together = !NVN.fxCtx || NVN.interacting;
    const fx = together ? context : NVN.fxCtx as CanvasRenderingContext2D;
    if (NVN.fx) {
      const hide = together && !!NVN.fxCtx;
      if (hide !== !!NVN.fxHidden) { NVN.fx.style.visibility = hide ? 'hidden' : ''; NVN.fxHidden = hide; }
    }
    if (fx !== context) { screenSpace(fx, NVN); fx.clearRect(0, 0, NVN.width, NVN.height); }
    worldSpace(fx, NVN);
    drawAnimated(fx, NVN, now, colors, focus, hub, view, animated);
    screenSpace(fx, NVN);
    ctx.view.drawLeader(fx, colors);
    ctx.view.positionCard();
    NVN.frameKeyStatic = moving || NVN.panning ? `${now}` : key;
    drawMinimap(colors);
    NVN.frameKey = key;
  }

  /*
   * The ground is a field (graph-field.ts). With motion off, or where the
   * system asks for reduced motion, the bends and the well stay and the light
   * and the ripples do not.
   */
  const REDUCED_MOTION = typeof window.matchMedia === 'function' ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  function fieldMotion(): boolean {
    return !!state.settings.motion && !(REDUCED_MOTION && REDUCED_MOTION.matches);
  }
  function fieldRipple(sx: number, sy: number): void {
    if (!NVN.fieldCtx || !fieldMotion() || !NVN.zoom) return;
    addRipple(NVN.fieldState, NVN, sx, sy, performance.now());
  }

  /*
   * A short note over the stage when a gesture did not do what the reader
   * may have meant: a wheel over the graph on the page scrolls the page, and
   * a finger scrolls the page too; zooming and moving the graph need Ctrl (or
   * the full view), or two fingers. Shown at most once every few seconds.
   */
  function gestureHint(kind: 'wheel' | 'touch'): void {
    const hint = element('neuralGestureHint');
    const now = performance.now();
    if (!hint || now - (NVN.hintAt || -1e9) < 6000) return;
    NVN.hintAt = now;
    const mac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
    hint.textContent = kind === 'wheel'
      ? `${mac ? '\u2318' : 'Ctrl'} + scroll to zoom \u00b7 or open the full view`
      : 'Two fingers move the graph \u00b7 or open the full view';
    hint.hidden = false;
    hint.classList.remove('is-leaving');
    clearTimeout(NVN.hintTimer);
    NVN.hintTimer = setTimeout(() => {
      hint.classList.add('is-leaving');
      NVN.hintTimer = setTimeout(() => { hint.hidden = true; hint.classList.remove('is-leaving'); }, 260);
    }, 2200);
  }

  /* The camera's moves are graph-camera.ts's; the map applies them. */
  function zoomAt(x: number, y: number, zoom: number): void {
    NVN.userCamera = true;
    const next = zoomAround(NVN, x, y, zoom);
    NVN.zoom = next.zoom; NVN.panX = next.panX; NVN.panY = next.panY;
  }
  function zoomBy(factor: number): void {
    NVN.userCamera = true;
    NVN.camTarget = zoomStep(NVN.camTarget || NVN, factor);
  }

  function stageExpanded(): boolean {
    return document.body.classList.contains('neural-stage-expanded');
  }

  let railHome: Comment | null = null;
  function dockRail(intoStage: boolean): void {
    const rail = element('neuralRail');
    const stage = element('neuralStage');
    if (!rail || !stage) return;
    if (intoStage) {
      if (!railHome) {
        railHome = document.createComment('neural-rail-home');
        (rail.parentNode as ParentNode & Node).insertBefore(railHome, rail);
      }
      stage.appendChild(rail);
      rail.classList.add('is-docked');
    } else if (railHome && railHome.parentNode) {
      railHome.parentNode.insertBefore(rail, railHome);
      rail.classList.remove('is-docked');
    }
  }

  function panelOpen(): boolean {
    const stage = element('neuralStage');
    return !!stage && stage.classList.contains('panel-open');
  }

  function setPanelOpen(open: boolean): void {
    const stage = element('neuralStage');
    const button = element('neuralPanelBtn');
    if (!stage) return;
    stage.classList.toggle('panel-open', open);
    NVN.insets = null;
    if (button) {
      button.setAttribute('aria-pressed', open ? 'true' : 'false');
      const label = open ? 'Hide modes and filters' : 'Modes and filters';
      button.setAttribute('aria-label', label);
      button.setAttribute('title', label);
    }
    /* The graph loses or regains width beside the panel on a wide screen. */
    requestAnimationFrame(() => requestAnimationFrame(() => fitGraph(true)));
  }

  function setStageExpanded(expanded: boolean): void {
    const stage = element('neuralStage');
    const button = element('neuralExpandBtn');
    if (!stage || stageExpanded() === expanded) return;
    document.body.classList.toggle('neural-stage-expanded', expanded);
    stage.classList.toggle('is-expanded', expanded);
    dockRail(expanded);
    placeMessages();
    /* Room decides the default: a wide screen can hold the panel and the graph
     * at once, a phone cannot, and the point of enlarging there was the room. */
    setPanelOpen(expanded && window.matchMedia('(min-width: 900px)').matches);
    if (button) {
      button.setAttribute('aria-pressed', expanded ? 'true' : 'false');
      const label = expanded ? 'Return the graph to the page' : 'Enlarge the graph';
      button.setAttribute('aria-label', label);
      button.setAttribute('title', label);
    }
    /* The canvas is resized by the observer; the graph still has to be re-fitted
     * into the space, and one frame later so the new size is measured. */
    requestAnimationFrame(() => requestAnimationFrame(() => fitGraph(true)));
    if (!expanded && button) button.focus();
  }

  function wireStageExpansion(): void {
    const button = element('neuralExpandBtn');
    if (!button || button.dataset.wired === '1') return;
    button.dataset.wired = '1';
    button.addEventListener('click', () => setStageExpanded(!stageExpanded()));
    element('neuralPanelBtn')?.addEventListener('click', () => setPanelOpen(!panelOpen()));
    document.addEventListener('keydown', event => {
      if (event.key !== 'Escape' || !stageExpanded()) return;
      /* A modal opened over the expanded stage owns Escape first. */
      if (document.querySelector('.scrim:not([hidden])')) return;
      event.preventDefault();
      /* Escape backs out one step at a time: the panel, then the enlargement. */
      if (panelOpen()) setPanelOpen(false);
      else setStageExpanded(false);
    });
  }

  /* What covers the stage's edges -- the status bar and search above, the tool
   * column on the right, and the modes panel on the left when the enlarged
   * stage has it open -- measured from the page until the stage next changes size. */
  function viewportInsets(): Insets {
    if (NVN.insets) return NVN.insets;
    const stage = element('neuralStage');
    const rail = element('neuralRail');
    const rect = NVN.canvas ? NVN.canvas.getBoundingClientRect() : null;
    if (!stage || !rect || !rect.width) return DEFAULT_INSETS;
    const top = stage.querySelector('.neural-stage-top');
    const tools = stage.querySelector('.neural-stage-tools');
    const docked = stage.classList.contains('panel-open') && rail && rail.classList.contains('is-docked') && window.matchMedia('(min-width: 900px)').matches;
    NVN.insets = stageInsets(rect, top ? top.getBoundingClientRect() : null, tools ? tools.getBoundingClientRect() : null, docked && rail ? rail.getBoundingClientRect() : null);
    return NVN.insets;
  }
  /* Frames a world rectangle in the part of the stage nothing covers
   * (graph-camera.ts), at once with motion off. */
  function fitRect(box: Box, animateFit = true, maxZoom: number = FIT.max, whole = false): void {
    if (!NVN.width || !NVN.height) { NVN.fitPending = true; return; }
    NVN.fitPending = false;
    const target = frameBox({ width: NVN.width, height: NVN.height, insets: viewportInsets(), layoutMode: NVN.layoutMode }, box, maxZoom, whole);
    NVN.userCamera = false;
    if (!animateFit || !state.settings.motion) { NVN.zoom = target.zoom; NVN.panX = target.panX; NVN.panY = target.panY; NVN.camTarget = null; return; }
    NVN.camTarget = target;
  }
  function fitGraph(animateFit = true): void {
    if (!(NVN.panels || []).length && !ctx.graph.visibleNodes().length) return;
    fitRect(layoutBounds(NVN.panels || []), animateFit);
  }

  return {
    setup, resize, layoutGraph, nodeRadius, worldToScreen, screenToWorld, invalidate, startLoop, stopLoop, fieldRipple,
    gestureHint, viewportInsets, fitRect, fitGraph, zoomAt, zoomBy, stageExpanded, panelOpen, setPanelOpen, setStageExpanded,
    wireStageExpansion
  };
}
