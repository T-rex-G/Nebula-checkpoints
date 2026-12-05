/*
 * The neural map's groups: a panel's rows opened, folded and paged; a panel
 * moved by its header and remembered where the reader put it; a group lit
 * and framed; and a group hidden until it is shown again.
 *
 * Where the reader has put each panel is kept per repository, mode and shape
 * of stage, and which groups they have hidden, in this browser only
 * (graph-memory.ts). Both go with the rest of the repository-scoped data when
 * the account changes.
 */

import type { NeuralContext, NeuralGroups } from './neural-context.ts';
import { TYPE_STYLE, isNodeType } from './graph-model.ts';
import { MAX_ROWS, PAGE_ROWS } from './graph-layout.ts';
import { panelBox, groupBox } from './graph-camera.ts';
import { placementKey as viewKey, placementMemory, readHiddenGroups, writeHiddenGroups, forgetHiddenGroups, type KeyValueStore } from './graph-memory.ts';

const clamp = (v: number, a: number, b: number): number => Math.max(a, Math.min(b, v));

export function createNeuralGroups(ctx: NeuralContext, storage: () => KeyValueStore | null): NeuralGroups {
  const NVN = ctx.map;
  const placements = placementMemory(storage);

  function placementKey(): string { return viewKey(ctx.page.state && ctx.page.state.work, NVN.mode, NVN.layoutMode); }
  function savedPlacements(): ReturnType<typeof placements.arrangement> { return placements.arrangement(placementKey(), NVN.dragPlacement); }
  function commitPlacement(type: string, x: number, y: number): void { placements.remember(placementKey(), type, x, y); }
  function hasPlacements(): boolean { return placements.has(placementKey()); }
  function resetPlacements(): void {
    placements.forget(placementKey());
    ctx.stage.layoutGraph();
    ctx.view.renderLegend();
    ctx.stage.fitGraph(true);
  }
  /* Moves a panel while it is dragged: its rows follow at once rather than
   * easing, so the panel is under the pointer the whole way. */
  function movePanel(type: string, x: number, y: number): void {
    NVN.dragPlacement = { type, x, y };
    ctx.stage.layoutGraph();
    const panel = NVN.panelByType && NVN.panelByType.get(type);
    if (panel) for (const member of panel.members) { const n = member as typeof NVN.nodes[number]; n.x = n.tx as number; n.y = n.ty as number; n.appear = 1; }
  }

  /* A group hidden from the sidebar leaves the graph until it is shown again;
   * the choice is this viewer's and is remembered in this browser. */
  function loadHiddenGroups(): void {
    const hidden = readHiddenGroups(storage);
    if (hidden) NVN.hiddenGroups = hidden as Set<string>;
  }
  function setGroupHidden(type: string, hidden: boolean): void {
    if (!isNodeType(type) || type === 'repo') return;
    if (hidden) NVN.hiddenGroups.add(type); else NVN.hiddenGroups.delete(type);
    if (hidden && NVN.focusGroup === type) NVN.focusGroup = null;
    writeHiddenGroups(storage, NVN.hiddenGroups as Parameters<typeof writeHiddenGroups>[1]);
    ctx.graph.applyMode();
    ctx.stage.fitGraph(true);
  }
  /* Every hidden group shown again, and the choice forgotten. */
  function showAllGroups(): void {
    NVN.hiddenGroups.clear();
    forgetHiddenGroups(storage);
    ctx.graph.applyMode();
    ctx.stage.fitGraph(true);
  }

  /* "+ n more" opens a group's rows; a second press folds them again. */
  function toggleGroupRows(type: string, open?: boolean | null): void {
    const expanded = NVN.expandedGroups;
    const opening = open == null ? !expanded.has(type) : open;
    if (opening) expanded.add(type); else { expanded.delete(type); NVN.groupPages.delete(type); }
    ctx.stage.layoutGraph();
    if (NVN.selected && NVN.selected.folded) ctx.view.selectNode(null);
    ctx.view.renderLegend();
    const panel = (NVN.panels || []).find(item => item.type === type);
    if (panel) ctx.stage.fitRect(panelBox(panel), true, 1.25, true);
  }
  /* The next or previous page of an opened group. Pages are the same height,
   * so nothing else on the stage moves. */
  function pageGroup(type: string, step: number): boolean {
    const panel = (NVN.panels || []).find(item => item.type === type);
    if (!panel || panel.pages <= 1) return false;
    const page = clamp(panel.page + step, 0, panel.pages - 1);
    if (page === panel.page) return false;
    NVN.groupPages.set(type, page);
    ctx.stage.layoutGraph();
    if (NVN.selected && NVN.selected.folded) ctx.view.selectNode(null);
    const next = NVN.panels.find(item => item.type === type);
    const live = document.getElementById('neuralLive');
    if (live && next) {
      const first = next.page * PAGE_ROWS + 1;
      const style = (TYPE_STYLE as Record<string, { plural?: string } | undefined>)[type];
      live.textContent = `${(style || {}).plural || type}: ${first} to ${Math.min(next.members.length, first + PAGE_ROWS - 1)} of ${next.members.length}.`;
    }
    return true;
  }
  /* Opens every group that folds, or folds them all again. */
  function setAllGroupsOpen(open: boolean): void {
    for (const panel of NVN.panels || []) {
      if (panel.members.length <= MAX_ROWS) continue;
      if (open) NVN.expandedGroups.add(panel.type);
      else { NVN.expandedGroups.delete(panel.type); NVN.groupPages.delete(panel.type); }
    }
    ctx.stage.layoutGraph();
    if (NVN.selected && NVN.selected.folded) ctx.view.selectNode(null);
    ctx.view.renderLegend();
    ctx.stage.fitGraph(true);
  }
  /* A group's name, pressed: it is lit and framed, and pressed again, let go of. */
  function focusGroup(type: string): void {
    NVN.focusGroup = NVN.focusGroup === type ? null : type;
    if (NVN.focusGroup) ctx.view.selectNode(null);
    ctx.view.renderLegend();
    const panel = (NVN.panels || []).find(item => item.type === NVN.focusGroup);
    if (panel) {
      ctx.stage.fitRect(groupBox(panel), true, 1.2, true);
      /* A framed group stays framed through a resize. */
      NVN.userCamera = true;
    } else ctx.stage.fitGraph(true);
  }

  return {
    savedPlacements, commitPlacement, hasPlacements, resetPlacements, movePanel, loadHiddenGroups, setGroupHidden, showAllGroups,
    toggleGroupRows, pageGroup, setAllGroupsOpen, focusGroup
  };
}
