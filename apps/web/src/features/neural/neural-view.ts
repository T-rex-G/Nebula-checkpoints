/*
 * The panels around the neural map's stage: the four summary cards and the
 * head's controls, the status line, the card a selected node opens, the list
 * of groups, the timeline of events, and the explanation of a connection.
 *
 * Selection opens a card beside the node rather than filling a panel off to
 * the side, so what was clicked and what it means are in the same place. The
 * camera moves only when it has to: when the node is off screen, or where the
 * card is about to cover it. The card stands beside the node where the stage
 * has room for both, along the bottom of the stage where it does not, and on
 * a phone as a sheet over the page, the only place with room to read it.
 */

import type { NeuralContext, NeuralView } from './neural-context.ts';
import type { NeuralNode } from './neural-map-state.ts';
import type { Palette } from './graph-paint.ts';
import { hexAlpha } from './graph-paint.ts';
import { PAGE_ROWS } from './graph-layout.ts';
import { approach } from './graph-camera.ts';
import { shortestPath } from './graph-path.ts';
import { summarize, streamLabel as streamLabelOf } from './graph-summary.ts';
import { timelineIndex, timelineCaption, eventStrip } from './graph-timeline.ts';
import { legendModel } from './graph-legend.ts';
import { CARD_WIDTH, cardMode as cardModeOf, cardModel, cardPlacement, leaderLine, announcement, type CardMode } from './graph-card.ts';
import { renderCard as drawCard, renderLegend as drawLegend, renderEvents, clearPanel, type CardHandlers, type LegendHandlers } from './NeuralPanels.tsx';
import { markup } from './neural-actions.ts';

/* What a press in the card or the groups list does: the composition's. */
export interface ViewHandlers { readonly card: CardHandlers; readonly legend: LegendHandlers }

export function createNeuralView(ctx: NeuralContext, handlers: ViewHandlers): NeuralView {
  const NVN = ctx.map;
  const element = (id: string): HTMLElement | null => document.getElementById(id);
  const toast = (message: string, kind: string): void => { if (typeof ctx.page.toast === 'function') ctx.page.toast(message, kind); };

  /* The four summary cards and the head's controls, as graph-summary.ts reads the repository. */
  function updateSummary(): void {
    if (!NVN.data) return;
    const work = ctx.page.state.work as { readonly owner: string; readonly repo: string };
    const summary = summarize({ data: NVN.data, nodes: NVN.nodes, events: NVN.events.length, work, catchUpError: !!NVN.catchUpError, now: Date.now() });
    const level = (el: HTMLElement, value: string): void => { const card = el.closest<HTMLElement>('.neural-kpi'); if (card) card.dataset.level = value; };
    const riskEl = element('neuralRiskScore');
    if (riskEl) { riskEl.textContent = summary.risk.text; level(riskEl, summary.risk.level); }
    const hint = element('neuralRiskHint');
    if (hint) hint.textContent = summary.risk.hint;
    const signals = element('neuralSignalCount'); if (signals) signals.textContent = summary.signals;
    const protectedEl = element('neuralProtectedCount'); if (protectedEl) protectedEl.textContent = summary.protectedCount;
    const recovery = element('neuralRecoveryState');
    if (recovery) { recovery.textContent = summary.recovery.text; level(recovery, summary.recovery.level); }
    const recoveryHint = element('neuralRecoveryHint');
    if (recoveryHint) recoveryHint.textContent = summary.recovery.hint;
    document.body.classList.toggle('neural-emergency-active', summary.emergency);
    NVN.emergency = summary.emergency;
    const roBtn = element('neuralReadOnlyBtn') as HTMLButtonElement | null;
    if (roBtn) { roBtn.textContent = summary.readOnlyLabel; roBtn.disabled = summary.readOnlyManaged; roBtn.title = summary.readOnlyTitle; }
    const liveBtn = element('neuralLiveBtn') as HTMLButtonElement | null;
    if (liveBtn) {
      liveBtn.disabled = summary.live.disabled;
      /* The control carries a full label and a short one for narrow widths;
         both change together, and the icon beside them stays. */
      const long = liveBtn.querySelector('.nh-long');
      const brief = liveBtn.querySelector('.nh-short');
      if (long) long.textContent = summary.live.label; else liveBtn.textContent = summary.live.label;
      if (brief) brief.textContent = summary.live.short;
      liveBtn.title = summary.live.title;
    }
  }

  function updateVisibleCount(): void {
    const count = ctx.graph.visibleNodes().length;
    NVN.visibleCount = count;
    const label = element('neuralStreamLabel');
    if (label && !NVN.loading) label.textContent = `${streamLabel()} \u00b7 ${count} NODES`;
  }

  function streamLabel(): string {
    return streamLabelOf({ paused: NVN.paused, catchUpError: !!NVN.catchUpError, data: NVN.data, liveStatus: NVN.liveStatus });
  }

  /*
   * The light beside the stream's words: steady when the reading last said the
   * map stands whole and current, amber otherwise, and amber while the map is
   * paused. The pause only covers that verdict: resumed, the light is what the
   * reading said, where it used to turn steady whatever the words beside it.
   */
  let steady = false;
  function setStream(label: string, live: boolean): void {
    steady = live;
    paintStream(label);
  }
  function paintStream(label: string): void {
    const wrap = document.querySelector('.neural-stream-state');
    const txt = element('neuralStreamLabel');
    if (txt) txt.textContent = label;
    if (wrap) wrap.classList.toggle('paused', !steady || NVN.paused);
  }
  /*
   * A reading has settled. Words it left that are the stream's own state get
   * the count of what is drawn, as every later redraw writes them: a whole
   * reading used to leave the bare words until something else was redrawn. A
   * message of its own -- a failure, a containment -- stays as it was said.
   */
  function settleStream(): void {
    const label = element('neuralStreamLabel');
    if (label && label.textContent === streamLabel()) updateVisibleCount();
  }
  /* Paused or resumed: the words say what the map is doing -- still syncing, if a reading is on its way. */
  function pauseChanged(): void {
    paintStream(NVN.paused ? 'PAUSED' : NVN.loading ? 'SYNCING' : streamLabel());
    updateVisibleCount();
  }

  function selectNode(node: NeuralNode | null, options: { readonly fly?: boolean; readonly announce?: boolean } = {}): void {
    const previous = NVN.selected;
    NVN.selected = node;
    if (!node) { closeCard(); return; }
    if (node.folded) {
      /* A node from a folded group, or from another page of an opened one,
       * opens its group at the page it is on. */
      NVN.expandedGroups.add(node.type);
      ctx.stage.layoutGraph();
      const panel = (NVN.panels || []).find(item => item.type === node.type);
      const index = panel ? panel.members.indexOf(node) : -1;
      if (panel && panel.pages > 1 && index >= 0) { NVN.groupPages.set(node.type, Math.floor(index / PAGE_ROWS)); ctx.stage.layoutGraph(); }
      renderLegend();
    }
    renderCard(node, previous !== node);
    /* Chosen from the keyboard, the node sends its own ripple through the
     * ground -- the press that would have made one never happened. */
    if (options.announce) { const at = ctx.stage.worldToScreen(node.tx ?? node.x, node.ty ?? node.y); ctx.stage.fieldRipple(at.x, at.y); }
    if (options.fly) flyToNode(node);
    if (options.announce) announceNode(node);
  }
  /* The camera goes to a chosen node only when it has to (graph-camera.ts). */
  function flyToNode(node: NeuralNode): void {
    const target = approach({
      camera: NVN, heading: NVN.camTarget, docked: cardDocked(), insets: ctx.stage.viewportInsets, cardWidth: CARD_WIDTH,
      panel: (NVN.panels || []).find(item => item.type === node.type) || null
    }, node as Parameters<typeof approach>[1]);
    if (!target) return;
    NVN.camTarget = target;
    NVN.userCamera = true;
  }

  function announceNode(node: NeuralNode): void {
    const live = element('neuralLive');
    if (!live || !node) return;
    live.textContent = announcement(node, NVN.edges);
  }

  let cardHome: Comment | null = null;
  function cardMode(): CardMode { return cardModeOf(window.innerWidth, ctx.stage.stageExpanded(), NVN.width); }
  function cardDocked(): boolean { return cardMode() !== 'float'; }
  function placeCardElement(card: HTMLElement): CardMode {
    const mode = cardMode();
    const stage = element('neuralStage');
    if (mode === 'sheet' && card.parentNode !== document.body) {
      if (!cardHome) { cardHome = document.createComment('neural-card-home'); (card.parentNode as Node).insertBefore(cardHome, card); }
      document.body.appendChild(card);
    } else if (mode !== 'sheet' && card.parentNode === document.body) {
      if (cardHome && cardHome.parentNode) cardHome.parentNode.insertBefore(card, cardHome);
      else if (stage) stage.appendChild(card);
    }
    card.classList.toggle('is-sheet', mode === 'sheet');
    card.classList.toggle('is-docked', mode === 'docked');
    return mode;
  }

  /* The card's words are graph-card.ts's and its markup NeuralPanels.tsx's; where it stands is the map's. */
  function renderCard(node: NeuralNode, fresh: boolean): void {
    const card = element('neuralCard');
    if (!card) return;
    drawCard(card, cardModel({ node, edges: NVN.edges, nodeById: ctx.graph.nodeById, explaining: !!NVN.explainStart, now: Date.now() }), handlers.card);
    card.style.setProperty('--node', node.color);
    card.hidden = false;
    NVN.cardMode = placeCardElement(card);
    if (fresh) {
      card.classList.remove('is-entering');
      void card.offsetWidth;
      card.classList.add('is-entering');
    }
    NVN.cardSize = { w: card.offsetWidth, h: card.offsetHeight };
    NVN.cardPos = null;
    positionCard();
  }
  function renderInspector(node: NeuralNode | null): void {
    if (node) renderCard(node, false);
    else closeCard();
  }
  function closeCard(): void {
    const card = element('neuralCard');
    if (!card || card.hidden) return;
    const hadFocus = card.contains(document.activeElement);
    card.hidden = true;
    clearPanel(card);
    card.classList.remove('is-sheet', 'is-docked');
    NVN.cardMode = null;
    if (card.parentNode === document.body && cardHome && cardHome.parentNode) cardHome.parentNode.insertBefore(card, cardHome);
    NVN.cardPos = null;
    if (hadFocus && NVN.canvas) NVN.canvas.focus({ preventScroll: true });
  }
  function positionCard(): void {
    const card = element('neuralCard');
    const node = NVN.selected;
    if (!card || card.hidden || !node) return;
    const mode = cardMode();
    if (mode !== NVN.cardMode) {
      NVN.cardMode = placeCardElement(card);
      NVN.cardSize = { w: card.offsetWidth, h: card.offsetHeight };
    }
    if (mode !== 'float') {
      if (NVN.cardPos) { card.style.left = ''; card.style.top = ''; NVN.cardPos = null; }
      return;
    }
    const size = NVN.cardSize || { w: card.offsetWidth, h: card.offsetHeight };
    const p = ctx.stage.worldToScreen(node.x, node.y);
    /* Clear of the node's panel, or of the node where it has none (graph-card.ts). */
    const panel = (NVN.panels || []).find(item => item.type === node.type);
    const span = panel
      ? { left: ctx.stage.worldToScreen(panel.x, 0).x, right: ctx.stage.worldToScreen(panel.x + panel.w, 0).x }
      : { left: p.x - ctx.stage.nodeRadius(node) - 12, right: p.x + ctx.stage.nodeRadius(node) + 12 };
    const { left, top, side } = cardPlacement({ width: NVN.width, height: NVN.height, size, at: p, span, insets: ctx.stage.viewportInsets() });
    const prev = NVN.cardPos;
    if (!prev || Math.abs(prev.left - left) > .5 || Math.abs(prev.top - top) > .5) {
      card.style.left = `${Math.round(left)}px`;
      card.style.top = `${Math.round(top)}px`;
      card.dataset.side = side;
      NVN.cardPos = { left, top, side, w: size.w, h: size.h };
    }
  }
  /* A thin line from the node to its card, so the card is visibly about that
   * node even after the graph has moved underneath it. */
  function drawLeader(context: CanvasRenderingContext2D, colors: Palette): void {
    const node = NVN.selected;
    const pos = NVN.cardPos;
    if (!node || !pos || cardDocked()) return;
    const card = element('neuralCard');
    if (!card || card.hidden) return;
    const p = ctx.stage.worldToScreen(node.x, node.y);
    /* The line leaves from the row's end, so it runs along the row it names (graph-card.ts). */
    const panel = (NVN.panels || []).find(item => item.type === node.type);
    const rowEnd = panel ? ctx.stage.worldToScreen(pos.side === 'right' ? panel.x + panel.w - 6 : panel.x + 6, node.y) : null;
    const { from, to } = leaderLine(p, ctx.stage.nodeRadius(node) * 1.1, pos as Parameters<typeof leaderLine>[2], rowEnd);
    context.save();
    context.strokeStyle = hexAlpha(node.color, .7);
    context.lineWidth = 1.2;
    context.setLineDash([3, 4]);
    context.beginPath(); context.moveTo(from.x, from.y); context.lineTo(to.x, to.y); context.stroke();
    context.setLineDash([]);
    context.fillStyle = colors.ink(node.color);
    context.beginPath(); context.arc(to.x, to.y, 3, 0, Math.PI * 2); context.fill();
    context.restore();
  }

  /*
   * The legend is the list of groups actually on screen, with their counts,
   * and each entry is a control: pressing one lights that group and frames it.
   */
  function syncResetChip(): void {
    const chip = element('neuralResetLayout');
    const stage = element('neuralStage');
    const moved = ctx.groups.hasPlacements();
    if (chip) chip.hidden = !moved;
    if (stage) stage.classList.toggle('has-placements', moved);
  }
  /* The groups list: what graph-legend.ts makes of the graph, drawn by NeuralPanels.tsx. */
  function renderLegend(): void {
    syncResetChip();
    const host = element('neuralLegend');
    if (!host) return;
    const legend = legendModel({
      nodes: NVN.nodes, panels: NVN.panels || [], expanded: NVN.expandedGroups, hidden: NVN.hiddenGroups,
      focusGroup: NVN.focusGroup, totals: NVN.totals || {}, moved: ctx.groups.hasPlacements()
    } as Parameters<typeof legendModel>[0]);
    NVN.focusGroup = legend.focusGroup;
    drawLegend(host, legend, handlers.legend);
    host.hidden = legend.empty;
  }

  function updateTimeline(toLatest: boolean): void {
    const range = element('neuralTimeline') as HTMLInputElement | null;
    if (!range) return;
    range.max = String(Math.max(0, NVN.events.length - 1));
    NVN.timelineIndex = timelineIndex(NVN.timelineIndex, NVN.events.length, !!toLatest);
    range.value = String(Math.max(0, NVN.timelineIndex));
    renderEventStrip(); updateTimelineCaption();
  }
  function setTimeline(index: number): void {
    if (!NVN.events.length) return;
    NVN.timelineIndex = timelineIndex(index, NVN.events.length, false);
    const range = element('neuralTimeline') as HTMLInputElement | null; if (range) range.value = String(NVN.timelineIndex);
    const ev = NVN.events[NVN.timelineIndex], node = ev ? ctx.graph.nodeById(ev.nodeId) : undefined;
    if (node && node.visible) selectNode(node, { fly: true });
    renderEventStrip(); updateTimelineCaption();
  }
  function updateTimelineCaption(): void {
    const cap = element('neuralTimelineCaption');
    if (!cap) return;
    cap.textContent = timelineCaption(NVN.events[NVN.timelineIndex], Date.now());
  }
  function renderEventStrip(): void {
    const host = element('neuralEventStrip'); if (!host) return;
    renderEvents(host, eventStrip(NVN.events, NVN.timelineIndex, Date.now()), setTimeline);
  }

  /* "Explain this connection": the shortest chain of relations between two nodes (graph-path.ts). */
  async function explainFromSelected(): Promise<void> {
    const node = NVN.selected;
    if (!node) { toast('Select a node first', 'err'); return; }
    if (!NVN.explainStart) {
      NVN.explainStart = node.id;
      NVN.highlightNodes = new Set([node.id]); NVN.highlightEdges = new Set(); ctx.stage.invalidate();
      toast(`Connection start: ${node.label}. Select another node and press Explain.`, 'ok');
      renderInspector(node); return;
    }
    if (NVN.explainStart === node.id) {
      NVN.explainStart = null; NVN.highlightNodes.clear(); NVN.highlightEdges.clear(); ctx.stage.invalidate();
      toast('Connection selection cleared', 'ok');
      renderInspector(node); return;
    }
    const result = shortestPath(NVN.nodes, NVN.edges, NVN.explainStart, node.id);
    const startNode = ctx.graph.nodeById(NVN.explainStart);
    if (!result) { toast('No relationship path was found in the current graph', 'err'); return; }
    NVN.highlightNodes = new Set(result.nodeIds);
    NVN.highlightEdges = new Set(result.edges.map(e => e.id));
    ctx.stage.invalidate();
    const steps = result.edges.map((edge, i) => {
      const from = ctx.graph.nodeById(result.nodeIds[i] as string), to = ctx.graph.nodeById(result.nodeIds[i + 1] as string);
      const direction = edge.reversed ? `${to && to.label} \u2190 ${edge.type} \u2190 ${from && from.label}` : `${from && from.label} \u2192 ${edge.type} \u2192 ${to && to.label}`;
      return `<div class="neural-rel"><b>${i + 1}.</b> ${markup(direction)}${edge.meta && edge.meta.verified ? ' <span class="neural-risk-pill normal">verified</span>' : ''}</div>`;
    }).join('');
    const critical = result.edges.filter(e => e.severity === 'critical').length;
    await ctx.page.modal({
      title: 'Explain this connection', okText: 'Keep path highlighted',
      bodyHTML: `<div class="neural-report-banner"><b>${markup(startNode && startNode.label)} \u2192 ${markup(node.label)}</b><p>${result.edges.length} relationship step(s) \u00b7 ${critical} critical edge(s). This explanation is deterministic and uses the graph evidence\u2014no AI API.</p></div><div class="neural-rel-list" style="margin-top:10px">${steps}</div>`
    });
    NVN.explainStart = null;
    renderInspector(node);
  }

  return {
    updateSummary, updateVisibleCount, streamLabel, setStream, settleStream, pauseChanged, selectNode, cardDocked, renderCard, renderInspector, closeCard,
    positionCard, drawLeader, renderLegend, updateTimeline, setTimeline, explainFromSelected
  };
}
