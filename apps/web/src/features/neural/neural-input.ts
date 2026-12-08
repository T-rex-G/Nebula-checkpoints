/*
 * The neural map's canvas, by pointer, finger, wheel and keyboard.
 *
 * A press is not yet a click: it becomes a drag or a pan once it moves past a
 * few pixels, and only a press that stayed put selects. Without that, every
 * pan that happened to start on a node picked the node up instead. A panel's
 * header is its handle. Two fingers pinch to zoom and move together to pan;
 * on the page, one finger and the wheel belong to the page, and a short note
 * says how to move the graph instead. (DRAG_THRESHOLD and the hit tests are
 * graph-pointer.ts's.)
 *
 * The keyboard walks the graph: arrows move to the nearest node in that
 * direction, Enter opens its card, Escape closes it, Page Up and Page Down
 * page the group, and every selection is announced, so the graph is usable
 * without seeing it.
 */

import type { NeuralContext } from './neural-context.ts';
import type { NeuralNode } from './neural-map-state.ts';
import type { Point } from './graph-scene.ts';
import { DRAG_THRESHOLD, hitNode as nodeAt, panelHitAt as panelPartAt, cursorFor, walkStep, walk, type PanelHit } from './graph-pointer.ts';

export function bindNeuralCanvas(ctx: NeuralContext): void {
  const NVN = ctx.map;
  const c = NVN.canvas;
  if (!c) return;
  const canvas: HTMLCanvasElement = c;
  const { stage, view, groups } = ctx;

  function pointerPos(e: { readonly clientX: number; readonly clientY: number }): Point {
    const r = canvas.getBoundingClientRect();
    return { x: e.clientX - r.left, y: e.clientY - r.top };
  }
  /* A node is hit on its disc or anywhere on its row, so its name is as good a target as its icon. */
  function hitNode(sx: number, sy: number): NeuralNode | null { return nodeAt(NVN, sx, sy) as NeuralNode | null; }
  /* What a press on a panel means, away from its rows: the header lights and
   * frames the group, "+ n more" opens it, the rest of the card is ground. */
  function panelHitAt(sx: number, sy: number): PanelHit | null { return panelPartAt(NVN, sx, sy); }

  const pts = new Map<number, Point>();
  let pinchDist = 0, pinchMid: Point | null = null, lastTap = 0;
  const twoFinger = (): boolean => pts.size >= 2;
  const pair = (): { a: Point; b: Point } => { const [a, b] = [...pts.values()] as [Point, Point]; return { a, b }; };
  const dist = (a: Point, b: Point): number => Math.hypot(a.x - b.x, a.y - b.y);
  const mid = (a: Point, b: Point): Point => ({ x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 });
  /* On the page (not the full view) one finger belongs to the page: it
   * scrolls past the graph, and a tap still opens a card. */
  const pageTouch = (e: PointerEvent): boolean => e.pointerType === 'touch' && !stage.stageExpanded();

  canvas.addEventListener('pointerdown', e => {
    try { canvas.setPointerCapture(e.pointerId); } catch { /* not capturable */ }
    const pos = pointerPos(e);
    pts.set(e.pointerId, pos);
    NVN.camTarget = null;
    if (twoFinger()) {
      const { a, b } = pair(); pinchDist = dist(a, b); pinchMid = mid(a, b);
      NVN.panning = false; NVN.draggingPanel = null; NVN.dragPlacement = null; NVN.pointerStart = null;
      return;
    }
    /* A press drops a ripple into the ground under the graph. */
    NVN.fieldState.pointer = pos;
    stage.fieldRipple(pos.x, pos.y);
    const node = hitNode(pos.x, pos.y);
    const panelHit = node ? null : panelHitAt(pos.x, pos.y);
    NVN.pointerStart = {
      x: pos.x, y: pos.y, panX: NVN.panX, panY: NVN.panY, node, moved: false,
      header: panelHit && panelHit.kind === 'header' ? panelHit.type : null,
      pageTouch: pageTouch(e)
    };
    NVN.lastPointer = pos;
  });
  canvas.addEventListener('pointermove', e => {
    const pos = pointerPos(e); NVN.lastPointer = pos;
    NVN.fieldState.pointer = pos;
    if (pts.has(e.pointerId)) pts.set(e.pointerId, pos);
    if (twoFinger()) {
      /* Two fingers pinch to zoom and move together to pan. */
      const { a, b } = pair();
      const d = dist(a, b), m = mid(a, b);
      if (pinchDist > 0 && d > 0) stage.zoomAt(m.x, m.y, NVN.zoom * (d / pinchDist));
      if (pinchMid) { NVN.panX += m.x - pinchMid.x; NVN.panY += m.y - pinchMid.y; NVN.userCamera = true; }
      pinchDist = d; pinchMid = m;
      return;
    }
    const start = NVN.pointerStart;
    if (start && pts.has(e.pointerId)) {
      if (!start.moved && Math.hypot(pos.x - start.x, pos.y - start.y) > DRAG_THRESHOLD) {
        start.moved = true;
        if (start.pageTouch) stage.gestureHint('touch');
        else if (start.header) {
          /* A panel's header is its handle: dragging it moves the panel. */
          const panel = NVN.panelByType && NVN.panelByType.get(start.header);
          if (panel) {
            const w = stage.screenToWorld(start.x, start.y);
            NVN.draggingPanel = { type: panel.type, dx: w.x - panel.x, dy: w.y - panel.y };
            canvas.style.cursor = 'grabbing';
          }
        } else { NVN.panning = true; NVN.userCamera = true; }
      }
      if (NVN.draggingPanel) {
        const w = stage.screenToWorld(pos.x, pos.y);
        groups.movePanel(NVN.draggingPanel.type, w.x - NVN.draggingPanel.dx, w.y - NVN.draggingPanel.dy);
      } else if (NVN.panning) {
        NVN.panX = start.panX + pos.x - start.x;
        NVN.panY = start.panY + pos.y - start.y;
      }
      return;
    }
    const hit = hitNode(pos.x, pos.y);
    if (hit !== NVN.hover) NVN.hover = hit;
    canvas.style.cursor = cursorFor(hit, hit ? null : panelHitAt(pos.x, pos.y));
  });
  canvas.addEventListener('pointerleave', () => { NVN.fieldState.pointer = null; if (!NVN.pointerStart) NVN.hover = null; });
  const up = (e: PointerEvent): void => {
    try { canvas.releasePointerCapture(e.pointerId); } catch { /* not captured */ }
    pts.delete(e.pointerId);
    /* A finger lifted is a hand gone: the light fades after it. */
    if (e.pointerType !== 'mouse' && !pts.size) NVN.fieldState.pointer = null;
    if (pts.size < 2) { pinchDist = 0; pinchMid = null; }
    const start = NVN.pointerStart;
    if (NVN.draggingPanel) {
      const placed = NVN.dragPlacement;
      NVN.draggingPanel = null; NVN.dragPlacement = null;
      if (placed && e.type === 'pointerup') groups.commitPlacement(placed.type, placed.x, placed.y);
      stage.layoutGraph();
      view.renderLegend();
    } else if (e.type === 'pointerup' && start && !start.moved && pts.size === 0) {
      const panelHit = start.node ? null : panelHitAt(start.x, start.y);
      if (start.node) view.selectNode(start.node, { fly: true });
      else if (panelHit && panelHit.kind === 'more') groups.toggleGroupRows(panelHit.type, true);
      else if (panelHit && panelHit.kind === 'less') groups.toggleGroupRows(panelHit.type, false);
      else if (panelHit && (panelHit.kind === 'prev' || panelHit.kind === 'next')) groups.pageGroup(panelHit.type, panelHit.kind === 'next' ? 1 : -1);
      else if (panelHit && panelHit.kind === 'header') groups.focusGroup(panelHit.type);
      else {
        if (NVN.selected || NVN.focusGroup) { view.selectNode(null); NVN.focusGroup = null; view.renderLegend(); }
        if (e.pointerType !== 'mouse') {
          const now = performance.now();
          if (now - lastTap < 320) { stage.fitGraph(true); lastTap = 0; } else lastTap = now;
        }
      }
    } else if (e.type === 'pointercancel' && start && start.pageTouch) stage.gestureHint('touch');
    NVN.panning = false; NVN.pointerStart = null;
    canvas.style.cursor = '';
  };
  canvas.addEventListener('pointerup', up); canvas.addEventListener('pointercancel', up);
  canvas.addEventListener('wheel', e => {
    /* On the page the wheel scrolls the page, as everywhere else on it;
     * Ctrl or Cmd with the wheel -- which is also what a trackpad pinch
     * sends -- zooms the graph. In the full view the wheel always zooms. */
    if (!stage.stageExpanded() && !e.ctrlKey && !e.metaKey) { stage.gestureHint('wheel'); return; }
    e.preventDefault();
    NVN.camTarget = null;
    const pos = pointerPos(e);
    stage.zoomAt(pos.x, pos.y, NVN.zoom * Math.exp(-e.deltaY * .0012));
  }, { passive: false });
  canvas.addEventListener('dblclick', e => {
    const pos = pointerPos(e);
    if (!hitNode(pos.x, pos.y)) stage.fitGraph(true);
  });
  canvas.addEventListener('keydown', canvasKey);
  /* A lost drawing context (a phone reclaiming memory during a rotation)
   * comes back blank; the next frame redraws everything. */
  for (const surface of [canvas, NVN.fx]) {
    if (!surface) continue;
    surface.addEventListener('contextlost', () => { NVN.staticKey = ''; });
    surface.addEventListener('contextrestored', () => { NVN.staticKey = ''; stage.invalidate(); stage.startLoop(); });
  }

  function canvasKey(e: KeyboardEvent): void {
    const key = e.key;
    if (key === 'Escape') {
      if (NVN.selected || NVN.focusGroup) { e.preventDefault(); e.stopPropagation(); NVN.focusGroup = null; view.selectNode(null); view.renderLegend(); }
      return;
    }
    if (key === '+' || key === '=') { e.preventDefault(); stage.zoomBy(1.2); return; }
    if (key === '-') { e.preventDefault(); stage.zoomBy(1 / 1.2); return; }
    if (key.toLowerCase() === 'f') { e.preventDefault(); stage.fitGraph(true); return; }
    /* Page Down and Page Up page the selected node's group, or the lit one;
     * the selection follows to the same row on the new page. */
    if (key === 'PageDown' || key === 'PageUp') {
      const type = (NVN.selected && NVN.selected.type !== 'repo' && NVN.selected.type) || NVN.focusGroup;
      const panel = type && (NVN.panels || []).find(item => item.type === type);
      if (!type || !panel) return;
      e.preventDefault();
      if (panel.footer === 'more') { groups.toggleGroupRows(type, true); return; }
      const row = NVN.selected ? panel.shown.indexOf(NVN.selected) : -1;
      if (!groups.pageGroup(type, key === 'PageDown' ? 1 : -1)) return;
      const next = NVN.panels.find(item => item.type === type);
      if (next && row >= 0 && next.shown.length) view.selectNode(next.shown[Math.min(row, next.shown.length - 1)] as NeuralNode, { fly: true, announce: true });
      return;
    }
    const step = walkStep(key);
    if (step) {
      e.preventDefault();
      const from = NVN.selected || NVN.nodes.find(n => n.type === 'repo' && n.visible);
      if (!from) return;
      const best = walk(NVN.nodes, from, step[0], step[1]);
      if (best) view.selectNode(best as NeuralNode, { fly: true, announce: true });
      return;
    }
    if ((key === 'Enter' || key === ' ') && !NVN.selected) {
      e.preventDefault();
      const repo = NVN.nodes.find(n => n.type === 'repo' && n.visible);
      if (repo) view.selectNode(repo, { fly: true, announce: true });
    }
  }
}
