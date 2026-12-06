/*
 * The neural map's state: one object, shared by the map's parts -- its
 * reading (neural-reading.ts), its stage (neural-stage.ts), its controls
 * (neural-input.ts), its groups (neural-groups.ts), its panels
 * (neural-view.ts) and the composition that wires them (neural-map.ts). The
 * browser suite reads copies of it through the probe.
 */

import type { GraphEvent, Mode } from './graph-model.ts';
import type { LayoutMode, Panel } from './graph-layout.ts';
import type { MapEdge, MapNode, Point } from './graph-scene.ts';
import type { CameraTarget, Insets } from './graph-camera.ts';
import type { FieldState } from './graph-field.ts';
import type { MiniMap } from './graph-renderer.ts';
import type { CardMode } from './graph-card.ts';
import type { LivePlacement } from './graph-memory.ts';
import type { LiveStream, MapData, ReadingState } from './neural-reading.ts';

/* A node as the map holds it, with whether the mode, the filters and the search admit it. */
export interface NeuralNode extends MapNode { inScope?: boolean }

/* Where a press began, and what it began on. */
export interface PointerStart {
  readonly x: number;
  readonly y: number;
  readonly panX: number;
  readonly panY: number;
  readonly node: NeuralNode | null;
  moved: boolean;
  readonly header: string | null;
  readonly pageTouch: boolean;
}

/* Where the floating card stands, and on which side of its node. */
export interface CardPosition { readonly left: number; readonly top: number; readonly side: string; readonly w: number; readonly h: number }

export interface NeuralMapState extends ReadingState {
  mode: Mode;
  /* Whether the reader has moved the camera since the graph was last framed. */
  userCamera: boolean;
  insets: Insets | null;
  canvas: HTMLCanvasElement | null;
  ctx: CanvasRenderingContext2D | null;
  dpr: number;
  width: number;
  height: number;
  zoom: number;
  panX: number;
  panY: number;
  nodes: NeuralNode[];
  edges: MapEdge[];
  events: GraphEvent[];
  data: MapData | null;
  selected: NeuralNode | null;
  hover: NeuralNode | null;
  panning: boolean;
  pointerStart: PointerStart | null;
  lastPointer: Point | null;
  filters: Record<string, boolean>;
  timelineIndex: number;
  raf: number;
  refreshTimer: ReturnType<typeof setInterval> | 0;
  lastFrame: number;
  camTarget: CameraTarget | null;
  focusGroup: string | null;
  panels: Panel[];
  panelByType: Map<string, Panel> | null;
  expandedGroups: Set<string>;
  groupPages: Map<string, number>;
  hiddenGroups: Set<string>;
  totals: Record<string, number>;
  layoutMode: LayoutMode;
  layoutAspectUsed: number;
  version: number;
  fx: HTMLCanvasElement | null;
  fxCtx: CanvasRenderingContext2D | null;
  fxHidden: boolean;
  field: HTMLCanvasElement | null;
  fieldCtx: CanvasRenderingContext2D | null;
  fieldState: FieldState;
  staticKey: string;
  frameKey: string;
  frameKeyStatic: string;
  frames: number;
  lastDraw: number;
  interacting: boolean;
  onScreen: boolean;
  cardSize: { readonly w: number; readonly h: number } | null;
  cardPos: CardPosition | null;
  cardMode: CardMode | null;
  fitPending: boolean;
  visibleCount: number;
  demo: boolean;
  emergency: boolean;
  search: string;
  resizeObserver: ResizeObserver | null;
  viewObserver: IntersectionObserver | null;
  reshapeTimer: ReturnType<typeof setTimeout> | undefined;
  refitTimer: ReturnType<typeof setTimeout> | undefined;
  hintAt: number;
  hintTimer: ReturnType<typeof setTimeout> | undefined;
  explainStart: string | null;
  highlightNodes: Set<string>;
  highlightEdges: Set<string>;
  draggingPanel: { readonly type: string; readonly dx: number; readonly dy: number } | null;
  dragPlacement: LivePlacement | null;
  minimap: HTMLCanvasElement | null;
  miniKey: string;
  miniMap: MiniMap | null;
  eventSource: LiveStream | null;
}

export function createMapState(now: number): NeuralMapState {
  return {
    active: false,
    loadedKey: '',
    loading: false,
    loadingKey: '',
    mode: 'security',
    paused: false,
    userCamera: false,
    insets: null,
    canvas: null,
    ctx: null,
    dpr: 1,
    width: 0,
    height: 0,
    zoom: 1,
    panX: 0,
    panY: 0,
    nodes: [],
    edges: [],
    events: [],
    data: null,
    selected: null,
    hover: null,
    panning: false,
    pointerStart: null,
    lastPointer: null,
    filters: { critical: true, warning: true, normal: true },
    timelineIndex: -1,
    raf: 0,
    refreshTimer: 0,
    lastFrame: now,
    camTarget: null,
    focusGroup: null,
    panels: [],
    panelByType: null,
    expandedGroups: new Set(),
    groupPages: new Map(),
    hiddenGroups: new Set(),
    totals: {},
    layoutMode: 'split',
    layoutAspectUsed: 0,
    version: 0,
    fx: null,
    fxCtx: null,
    fxHidden: false,
    field: null,
    fieldCtx: null,
    fieldState: { pointer: null, px: 0, py: 0, light: 0, ripples: [], sig: '' },
    staticKey: '',
    frameKey: '',
    frameKeyStatic: '',
    frames: 0,
    lastDraw: 0,
    interacting: false,
    onScreen: true,
    cardSize: null,
    cardPos: null,
    cardMode: null,
    fitPending: false,
    visibleCount: 0,
    demo: false,
    emergency: false,
    search: '',
    resizeObserver: null,
    viewObserver: null,
    reshapeTimer: undefined,
    refitTimer: undefined,
    hintAt: -1e9,
    hintTimer: undefined,
    eventSource: null,
    eventSourceKey: '',
    liveReloadTimer: 0,
    explainStart: null,
    highlightNodes: new Set(),
    highlightEdges: new Set(),
    draggingPanel: null,
    dragPlacement: null,
    minimap: null,
    miniKey: '',
    miniMap: null,
    intelligenceCursor: '',
    catchUpBusy: false,
    catchUpPending: false,
    reloadPending: false,
    catchUpError: '',
    catchUpRetries: 0,
    loadController: null,
    catchUpController: null,
    liveStatus: 'disconnected'
  };
}
