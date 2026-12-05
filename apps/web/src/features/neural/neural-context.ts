/*
 * How the neural map's parts reach one another. The map is one object of
 * state and five parts that act on it: the graph (neural-map.ts), the stage
 * (neural-stage.ts), the groups (neural-groups.ts), the panels
 * (neural-view.ts) and the controls (neural-input.ts). Each part is made with
 * this context and calls the others through it, when it runs rather than when
 * it is made, so the composition can make them in any order.
 */

import type { NeuralMapState, NeuralNode } from './neural-map-state.ts';
import type { MapData, NeuralWork } from './neural-reading.ts';
import type { Box, Point } from './graph-scene.ts';
import type { Palette } from './graph-paint.ts';
import type { Insets } from './graph-camera.ts';
import type { PlacementMemory } from './graph-memory.ts';
import type { ModalRequest } from '../../components/modal.ts';

/* What the map is given by the workbench. */
export interface NeuralWorkbench {
  readonly state: {
    readonly work: NeuralWork | null;
    readonly me: unknown;
    readonly settings: { readonly motion?: boolean };
    readonly uiEpoch: number;
  };
  readonly api: (path: string, init?: { method?: string; body?: unknown; signal?: AbortSignal }) => Promise<unknown>;
  readonly toast?: (message: string, kind?: string) => void;
  readonly modal: (request: ModalRequest) => Promise<boolean>;
  readonly exposureRuleLabel?: (rule: unknown) => string;
  readonly dispositionWords?: unknown;
  readonly securityScanFlow?: () => unknown;
  readonly exportActivityFlow?: () => unknown;
  readonly openFile?: (path: string | undefined) => unknown;
  readonly switchTab: (tab: string) => unknown;
  readonly recoveryFlow?: () => unknown;
  readonly openSafeguards?: () => unknown;
  readonly setSafety: (patch: { readOnly: boolean }) => Promise<unknown>;
  readonly stepUpApi: (action: string, scope: object, path: string, init: { method: string; body: unknown }, label: string) => Promise<unknown>;
  readonly dlFile?: (name: string, text: string, type: string) => void;
  readonly currentTab?: () => string;
  readonly purgeLocalData: (full: boolean) => Promise<unknown>;
}

/* The graph: the readings made into nodes, and what the mode, the filters and the search admit. */
export interface NeuralGraph {
  build(data: MapData): void;
  applyMode(options?: { readonly instant?: boolean }): void;
  nodeById(id: string): NeuralNode | undefined;
  visibleNodes(): NeuralNode[];
  dataGaps(data: MapData): readonly unknown[];
}

/* The stage: its canvases, their size, the layout, the frame loop, the camera and the enlarged view. */
export interface NeuralStage {
  setup(): void;
  resize(): void;
  layoutGraph(options?: { readonly instant?: boolean }): void;
  nodeRadius(node: NeuralNode): number;
  worldToScreen(x: number, y: number): Point;
  screenToWorld(x: number, y: number): Point;
  invalidate(): void;
  startLoop(): void;
  stopLoop(): void;
  fieldRipple(sx: number, sy: number): void;
  gestureHint(kind: 'wheel' | 'touch'): void;
  viewportInsets(): Insets;
  fitRect(box: Box, animateFit?: boolean, maxZoom?: number, whole?: boolean): void;
  fitGraph(animateFit?: boolean): void;
  zoomAt(x: number, y: number, zoom: number): void;
  zoomBy(factor: number): void;
  stageExpanded(): boolean;
  panelOpen(): boolean;
  setPanelOpen(open: boolean): void;
  setStageExpanded(expanded: boolean): void;
  wireStageExpansion(): void;
}

/* The groups: their rows opened and paged, their panels moved and remembered, and those hidden. */
export interface NeuralGroups {
  savedPlacements(): ReturnType<PlacementMemory['arrangement']>;
  commitPlacement(type: string, x: number, y: number): void;
  hasPlacements(): boolean;
  resetPlacements(): void;
  movePanel(type: string, x: number, y: number): void;
  loadHiddenGroups(): void;
  setGroupHidden(type: string, hidden: boolean): void;
  showAllGroups(): void;
  toggleGroupRows(type: string, open?: boolean | null): void;
  pageGroup(type: string, step: number): boolean;
  setAllGroupsOpen(open: boolean): void;
  focusGroup(type: string): void;
}

/* The panels around the stage: the summary, the card, the groups list and the timeline. */
export interface NeuralView {
  updateSummary(): void;
  updateVisibleCount(): void;
  streamLabel(): string;
  setStream(label: string, live: boolean): void;
  settleStream(): void;
  pauseChanged(): void;
  selectNode(node: NeuralNode | null, options?: { readonly fly?: boolean; readonly announce?: boolean }): void;
  cardDocked(): boolean;
  renderCard(node: NeuralNode, fresh: boolean): void;
  renderInspector(node: NeuralNode | null): void;
  closeCard(): void;
  positionCard(): void;
  drawLeader(ctx: CanvasRenderingContext2D, colors: Palette): void;
  renderLegend(): void;
  updateTimeline(toLatest: boolean): void;
  setTimeline(index: number): void;
  explainFromSelected(): Promise<void>;
}

export interface NeuralContext {
  readonly map: NeuralMapState;
  readonly page: NeuralWorkbench;
  graph: NeuralGraph;
  stage: NeuralStage;
  groups: NeuralGroups;
  view: NeuralView;
}
