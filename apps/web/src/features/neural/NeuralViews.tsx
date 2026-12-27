/*
 * What Neural's two experiences draw alike, whatever their records are: the filters, the map, the list, the timeline,
 * and the detail of the record in focus with its relations (NeuralPage.tsx reads the records and says what each is).
 *
 * The map is for the eye and the pointer: panned by dragging, zoomed with its buttons, Ctrl and the wheel, or two
 * fingers; one finger moved up or down scrolls the page past it. The list and the timeline hold the same records and
 * are the way through by keyboard and screen reader. A solid line is observed, a thick one verified, a dashed one
 * inferred. The camera moves smoothly only for a reader who allows motion.
 *
 * Beside the views on a wide screen, the detail takes their place on a narrow one, with a way back to the record it
 * was opened from.
 *
 * An investigation (Investigation.tsx) draws with the same parts. What it needs beyond them is asked for by what its
 * records and its map say of themselves, and is not there for the two experiences.
 */
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, PointerEvent as ReactPointerEvent, ReactElement, ReactNode } from 'react';

import { dayHeading, localDay } from '../activity/activity-model.ts';
import type { Look } from '../assets/assets-model.ts';
import { Fact, StatusChip, StatusMark, ToneIcon, When } from '../assets/AssetPages.tsx';
import { CopyText, SeverityIcon, SeverityMark } from '../code-security/FindingsPage.tsx';
import { SEVERITIES, oneOf } from '../code-security/scan-model.ts';
import type { Severity } from '../code-security/scan-model.ts';
import { ZOOM, zoomAround, zoomStep } from './graph-camera.ts';
import type { CameraTarget } from './graph-camera.ts';
import { short } from './graph-model.ts';
import type { GraphPath } from './graph-path.ts';
import { VIEWS } from './neural-address.ts';
import type { View } from './neural-address.ts';
import { recordWords, relationWords } from './relationships-model.ts';
import { GRID, edgeLine, frameHeight, frameMap, layoutColumns, reveal, stemLine, timelineOf } from './workspace-graph.ts';
import type { Columned, Columns, Grid, Layout, NodeFact, Size, WorkspaceEdge } from './workspace-graph.ts';

/* What is drawn of a record, whichever experience it is from. */
export type Drawn<K extends string> = Columned & {
  readonly kind: K; readonly detail: string; readonly look: Look; readonly facts: readonly NodeFact[]; readonly ids: readonly (readonly [string, string])[];
  /* An investigation's: what may be said of it in a word or two, whether that is what can be relied on, what it is where its column holds more than one kind, and when it ended. */
  readonly status?: string; readonly isConclusion?: boolean; readonly word?: string; readonly until?: string | null;
  /* What its card says in the status's place, where that is too long for one. */
  readonly mark?: string;
};
/* The severity a record of an investigation is drawn with, as a shape of its own. The two experiences mark theirs by its look. */
const graveOf = ({ status, severity }: Drawn<string>): Severity | null => (status !== undefined && oneOf(SEVERITIES, severity) ? severity : null);

/* From this width the detail stands beside the views (workspace.css says the same); below it, it takes their place. */
const SIDE_BY_SIDE = '(min-width: 1100px)';
export const sideBySide = (): boolean => window.matchMedia(SIDE_BY_SIDE).matches;
/* The list first where the map would leave no room to scroll past it: a narrow screen, or a short one (a phone held sideways). */
const LIST_FIRST = '(max-width: 719.98px), (max-height: 539.98px)';
export const usualView = (): View => (window.matchMedia(LIST_FIRST).matches ? 'list' : 'map');

/* ---- The map -------------------------------------------------------------------------------------------------- */

const HEAD_Y = -28;
const ZOOM_STEP = 1.25;
const WHEEL_STEP = 1.1;
/* A press that moves less than this is a click on what is under it, not a drag. */
const DRAG_SLOP = 4;
const LABEL_CHARS = 30;
const DETAIL_CHARS = 36;
const HALF = 0.5;
/* The bar of a node's tone, as far from its top as from its foot. */
const TONE_H = 28;

interface Point { readonly x: number; readonly y: number }
const between = (a: Point, b: Point): Point => ({ x: (a.x + b.x) * HALF, y: (a.y + b.y) * HALF });
const apart = (a: Point, b: Point): number => Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));


/* The map's camera, moved by a pointer, two fingers or the wheel; a press that never moved chooses what is under it. */
function useCamera(stage: React.RefObject<HTMLDivElement | null>, size: Size | null, onSelect: (id: string) => void): {
  readonly camera: CameraTarget; readonly setCamera: React.Dispatch<React.SetStateAction<CameraTarget>>; readonly dragging: boolean;
  readonly handlers: Pick<React.SVGProps<SVGSVGElement>, 'onPointerDown' | 'onPointerMove' | 'onPointerUp' | 'onPointerCancel'>;
} {
  const [camera, setCamera] = useState<CameraTarget>({ zoom: 1, panX: 0, panY: 0 });
  const [dragging, setDragging] = useState(false);
  const held = useRef(new Map<number, Point>());
  const moved = useRef(false);
  const about = useCallback((point: Point, factor: number) => {
    const rect = stage.current?.getBoundingClientRect();
    if (!rect || !size) return;
    setCamera(now => zoomAround({ ...size, dpr: 1, ...now }, point.x - rect.left, point.y - rect.top, now.zoom * factor));
  }, [stage, size]);
  /* Ctrl or Command with the wheel (and a trackpad's pinch) zooms about the pointer; the wheel alone scrolls the page. */
  useEffect(() => {
    const element = stage.current;
    if (!element) return undefined;
    const wheel = (event: WheelEvent): void => {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      about({ x: event.clientX, y: event.clientY }, event.deltaY < 0 ? WHEEL_STEP : 1 / WHEEL_STEP);
    };
    element.addEventListener('wheel', wheel, { passive: false });
    return () => element.removeEventListener('wheel', wheel);
  }, [stage, about]);
  const down = (event: ReactPointerEvent<SVGSVGElement>): void => {
    if (!held.current.size) moved.current = false;
    held.current.set(event.pointerId, { x: event.clientX, y: event.clientY });
  };
  const move = (event: ReactPointerEvent<SVGSVGElement>): void => {
    const from = held.current.get(event.pointerId);
    if (!from) return;
    const to = { x: event.clientX, y: event.clientY };
    if (!moved.current && held.current.size === 1 && Math.hypot(to.x - from.x, to.y - from.y) < DRAG_SLOP) return;
    if (!moved.current) { moved.current = true; setDragging(true); }
    if (!event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.setPointerCapture(event.pointerId);
    const other = [...held.current].find(([id]) => id !== event.pointerId)?.[1];
    held.current.set(event.pointerId, to);
    const [before, after] = other ? [between(from, other), between(to, other)] : [from, to];
    if (other) about(after, apart(to, other) / apart(from, other));
    setCamera(now => ({ ...now, panX: now.panX + after.x - before.x, panY: now.panY + after.y - before.y }));
  };
  const up = (event: ReactPointerEvent<SVGSVGElement>): void => {
    held.current.delete(event.pointerId);
    if (held.current.size) return;
    setDragging(false);
    const id = moved.current ? null : (event.target as Element).closest('[data-node]')?.getAttribute('data-node');
    if (id) onSelect(id);
  };
  const cancel = (event: ReactPointerEvent<SVGSVGElement>): void => { held.current.delete(event.pointerId); moved.current = true; if (!held.current.size) setDragging(false); };
  return { camera, setCamera, dragging, handlers: { onPointerDown: down, onPointerMove: move, onPointerUp: up, onPointerCancel: cancel } };
}

interface ViewProps<K extends string, N extends Drawn<K>> {
  readonly columns: Columns<K>; readonly nodes: readonly N[]; readonly selected: string | null; readonly onSelect: (id: string) => void;
}

/*
 * A map on which each record keeps its place, laid out by whoever draws it, under a key that is the same for as long as
 * the places are. The camera is set once for a key, and is the reader's from then on: `keep` and `kept` hold it while
 * another view is shown. Its cards say what may be said of a record above its name, and its lanes keep their names in sight.
 */
export interface Fixed<N> { readonly key: string; readonly layout: Layout<N>; readonly grid: Grid; readonly keep: (framed: Framed) => void; readonly kept: () => Framed | null }
export interface Framed { readonly key: string; readonly size: Size; readonly camera: CameraTarget }
/* The camera of a fixed map: set for a new key; held at the top left when the stage takes another size; and moved to a record that is chosen out of sight. */
function useFixed<N extends Drawn<string>>(fixed: Fixed<N> | undefined, size: Size | null, selected: string | null, camera: CameraTarget, setCamera: React.Dispatch<React.SetStateAction<CameraTarget>>): void {
  const told = useRef<Framed | null>(null);
  useLayoutEffect(() => {
    if (!fixed || !size) return;
    const before = told.current ?? fixed.kept();
    const place = fixed.layout.placed.find(one => one.node.id === selected);
    const held = before?.key === fixed.key
      ? { ...before.camera, panX: before.camera.panX + (before.size.width - size.width) * HALF, panY: before.camera.panY + (before.size.height - size.height) * HALF } : frameMap(size, fixed.layout.box, false);
    const next = place ? reveal(held, size, { minX: place.x, minY: place.y, maxX: place.x + fixed.grid.width, maxY: place.y + fixed.grid.height }, fixed.layout.box) : held;
    told.current = { key: fixed.key, size, camera: next };
    setCamera(next);
    /* What is laid out anew keeps the camera: only another key, another size or another record moves it. */
  }, [fixed?.key, size, selected, setCamera]);
  useEffect(() => {
    if (!fixed || !told.current) return;
    told.current = { ...told.current, camera };
    fixed.keep(told.current);
  }, [fixed, camera]);
}

const LINE_CHARS = 24;
/* A name on two lines at most, broken between two words where it can be. */
function nameLines(name: string): readonly string[] {
  if (name.length <= LINE_CHARS) return [name];
  const space = name.lastIndexOf(' ', LINE_CHARS);
  const cut = space > 0 ? space : LINE_CHARS;
  return [name.slice(0, cut), short(name.slice(cut).trim(), LINE_CHARS)];
}
const STATUS_Y = 19;
const NAME_Y = 37;
const LINE_H = 15;
const CHIP_INSET = 6;
const ICON = 12;
/* A card that says what may be said of the record above its name; where that is what can be relied on, it stands in a chip. An icon is an svg of its own and fills the one it stands in. */
function StatusCard({ node, grid }: { readonly node: Drawn<string>; readonly grid: Grid }): ReactElement {
  const severity = graveOf(node);
  return (
    <>
      <rect className="ws-neural-box" width={grid.width} height={grid.height} rx={8} />
      {node.isConclusion ? <rect className="ws-neural-verdict" x={CHIP_INSET} y={CHIP_INSET} width={grid.width - CHIP_INSET - CHIP_INSET} height={18} rx={9} /> : null}
      <svg className="ws-neural-icon" x={11} y={9} width={ICON} height={ICON} viewBox={`0 0 ${ICON} ${ICON}`}>{severity ? <SeverityIcon severity={severity} /> : <ToneIcon glyph={node.look.glyph} />}</svg>
      <text className="ws-neural-status" x={29} y={STATUS_Y}>{short(node.mark || node.status || node.word || '', LINE_CHARS)}</text>
      {nameLines(node.label).map((line, at) => <text key={line} className="ws-neural-label" x={11} y={NAME_Y + at * LINE_H}>{line}</text>)}
    </>
  );
}

/* The names of the lanes, at the head of the stage whatever part of the map is in it, and how many each holds that are not drawn. */
const HEADS_H = 36;
const HEADS_LINE = 23;
/* How wide a letter of a lane's name is, and the fewest of them that are shown. */
const LANE_CHAR = 6.6;
const FEWEST = 4;
function LaneHeads<K extends string>({ columns, counts, hidden, grid, camera, width }: {
  readonly columns: Columns<K>; readonly counts: ReadonlyMap<string, number>; readonly hidden: Layout['hidden']; readonly grid: Grid; readonly camera: CameraTarget; readonly width: number;
}): ReactElement {
  const across = (grid.width + grid.columnGap) * camera.zoom;
  const room = Math.floor((across - grid.columnGap * HALF * camera.zoom) / LANE_CHAR);
  return (
    <>
      <rect className="ws-neural-heads" width={width} height={HEADS_H} />
      {columns.kinds.map((kind, at) => {
        const count = counts.get(kind) ?? 0, more = hidden[kind];
        const figure = ` ${count - (more ?? 0)}${more ? ` + ${more} in the list` : ''}`;
        return (
          <g key={kind} className="ws-neural-camera" style={{ transform: `translate(${width * HALF + camera.panX + at * across}px, 0px)` }}>
            <text className="ws-neural-head" y={HEADS_LINE}>{short(columns.label(kind, count), Math.max(room - figure.length, FEWEST))}<tspan className="ws-neural-head-count">{figure}</tspan></text>
          </g>
        );
      })}
    </>
  );
}

/* The lines that stand out, by their ids: those of the record chosen, and those of the way to it. Without them it is each that joins two records that do. */
export type Lines = ReadonlyMap<string, 'own' | 'way'>;
function NeuralMap<K extends string, N extends Drawn<K>>({ columns, nodes, edges, selected, lit, lines, first, fixed, onSelect }: ViewProps<K, N> & {
  readonly edges: readonly WorkspaceEdge[]; readonly lit: ReadonlySet<string> | null; readonly lines?: Lines | null | undefined; readonly first: ReadonlySet<string>; readonly fixed?: Fixed<N> | undefined;
}): ReactElement {
  const stage = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<Size | null>(null);
  const { camera, setCamera, dragging, handlers } = useCamera(stage, size, onSelect);
  const given = fixed?.layout, grid = fixed?.grid ?? GRID;
  const layout = useMemo(() => given ?? layoutColumns(nodes, columns, first), [given, nodes, columns, first]);
  const at = useMemo(() => new Map(layout.placed.map(one => [one.node.id, one])), [layout]);
  const box = useMemo(() => (given ? given.box : { ...layout.box, minY: layout.box.minY + HEAD_Y - grid.height }), [given, layout, grid]);
  /* A node chosen stands in the middle across, with what it hangs from and what hangs from it either side. */
  const chosen = selected ? at.get(selected) : undefined;
  const centre = chosen ? chosen.x + grid.width * HALF : null;
  const frame = useCallback((whole: boolean): CameraTarget | null => (size ? frameMap(size, box, whole, centre) : null), [size, box, centre]);
  useFixed(fixed, size, selected, camera, setCamera);
  const isFixed = fixed !== undefined;
  useEffect(() => {
    const element = stage.current;
    if (!element) return undefined;
    const measure = (): void => setSize({ width: element.clientWidth, height: element.clientHeight });
    measure();
    const watch = new ResizeObserver(measure);
    watch.observe(element);
    return () => watch.disconnect();
  }, []);
  /* What is shown changed, or the stage did: framed again, readably. */
  useEffect(() => { const next = isFixed ? null : frame(false); if (next) setCamera(next); }, [frame, setCamera, isFixed]);

  const zoomBy = (factor: number): void => setCamera(now => zoomStep(now, factor));
  const width = size?.width ?? 0, height = size?.height ?? 0;
  const heads = isFixed ? [] : columns.kinds.map(kind => ({ kind, placed: layout.placed.filter(one => one.node.kind === kind) })).filter(one => one.placed.length);
  const counts = useMemo(() => nodes.reduce((all, one) => all.set(one.kind, (all.get(one.kind) ?? 0) + 1), new Map<string, number>()), [nodes]);
  /* Drawn once for what it holds: a camera that moves does not draw it again. */
  const drawing = useMemo(() => (
    <>
      {layout.rules?.map(y => <line key={y} className="ws-neural-rule" x1={layout.box.minX} x2={layout.box.maxX} y1={y} y2={y} />)}
      {edges.map(edge => {
        const from = at.get(edge.source), to = at.get(edge.target);
        if (!from || !to) return null;
        const on = lines ? lines.has(edge.id) : !lit || (lit.has(edge.source) && lit.has(edge.target));
        return <path key={edge.id} className="ws-neural-edge" data-basis={edge.basis} data-dim={on ? undefined : 'true'} data-lit={lines?.get(edge.id)} d={isFixed ? stemLine(from, to, grid) : edgeLine(from, to)} />;
      })}
      {layout.placed.map(({ node, x, y }) => (
        <g key={node.id} className="ws-neural-node" data-node={node.id} data-tone={graveOf(node) ?? node.look.tone} data-selected={node.id === selected ? 'true' : undefined}
          data-dim={lit && !lit.has(node.id) ? 'true' : undefined} data-match={first.has(node.id) ? 'true' : undefined} transform={`translate(${x} ${y})`}>
          <title>{[node.label, node.status, node.detail].filter(Boolean).join('\n')}</title>
          {isFixed ? <StatusCard node={node} grid={grid} /> : (
            <>
              <rect className="ws-neural-box" width={grid.width} height={grid.height} rx={8} />
              <rect className="ws-neural-tone" width={4} height={TONE_H} x={8} y={8} rx={2} />
              <text className="ws-neural-label" x={20} y={18}>{short(node.label, LABEL_CHARS)}</text>
              <text className="ws-neural-sub" x={20} y={34}>{short(node.detail, DETAIL_CHARS)}</text>
            </>
          )}
        </g>
      ))}
    </>
  ), [layout, edges, at, lit, lines, first, selected, grid, isFixed]);
  /* A fixed map that is low takes no more of the page than it fills. */
  const low = fixed ? { '--ws-map-h': `${Math.ceil(frameHeight(fixed.layout.box))}px` } as CSSProperties : undefined;
  return (
    <div className="ws-neural-stage" ref={stage} style={low} data-dragging={dragging ? 'true' : undefined} data-fixed={isFixed ? 'true' : undefined}>
      <div className="ws-neural-tools" role="group" aria-label="Map view">
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label="Zoom in" disabled={camera.zoom >= ZOOM.max} onClick={() => zoomBy(ZOOM_STEP)}>+</button>
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label="Zoom out" disabled={camera.zoom <= ZOOM.min} onClick={() => zoomBy(1 / ZOOM_STEP)}>−</button>
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => { const next = frame(true); if (next) setCamera(next); }}>Fit all</button>
      </div>
      {/* The map is drawn for the eye and the pointer; the list and the timeline hold the same records for the keyboard and a screen reader. */}
      <svg className="ws-neural-svg" width={width} height={height} aria-hidden="true" focusable="false" {...handlers}>
        <g className="ws-neural-camera" style={{ transform: `translate(${width * HALF + camera.panX}px, ${height * HALF + camera.panY}px) scale(${Math.min(camera.zoom, ZOOM.max)})` }}>
          {heads.map(({ kind, placed }) => (
            <text key={kind} className="ws-neural-head" x={placed[0]?.x ?? 0} y={HEAD_Y}>
              {columns.label(kind, placed.length)} {placed.length}{layout.hidden[kind] ? ` + ${layout.hidden[kind]} in the list` : ''}
            </text>
          ))}
          {drawing}
        </g>
        {isFixed ? <LaneHeads columns={columns} counts={counts} hidden={layout.hidden} grid={grid} camera={camera} width={width} /> : null}
      </svg>
    </div>
  );
}

/* ---- The list and the timeline: the same records, each a button that focuses it --------------------------------------- */

/* The most a group shows at once; narrowing or focusing shows the rest. */
export const LIST_ROWS = 200;
const rowId = (id: string): string => `[data-record="${CSS.escape(id)}"]`;

/* When a record came to be, and until when it was so, where it ended. */
const Lasted = ({ at, until }: Pick<Drawn<string>, 'at' | 'until'>): ReactElement | null => (at || until ? <>{at ? <When at={at} /> : null}{until ? <> until <When at={until} /></> : null}</> : null);

/* `when` stands in the time's place where a view tells it apart. */
export function RecordRow<K extends string>({ node, kind, selected, when, onSelect }: {
  readonly node: Drawn<K>; readonly kind: string | null; readonly selected: boolean; readonly when?: ReactNode; readonly onSelect: (id: string) => void;
}): ReactElement {
  const severity = graveOf(node);
  const said = [kind, node.isConclusion ? '' : node.status, node.detail].filter(Boolean).join(' · ');
  const dated = node.at || node.until ? <Lasted at={node.at} until={node.until} /> : null;
  const time = when === undefined ? dated : when;
  return (
    <li>
      <button type="button" className="ws-row-button ws-neural-row" data-tone={severity ?? node.look.tone} data-record={node.id} aria-pressed={selected} onClick={() => onSelect(node.id)}>
        <span className="ws-finding-line">
          {severity ? <SeverityMark severity={severity}>{node.label}</SeverityMark> : <StatusMark look={node.look}>{node.label}</StatusMark>}
          {node.isConclusion ? <StatusChip look={node.look}>{node.status}</StatusChip> : null}
        </span>
        <span className="ws-row-meta">{said}{time ? <>{said ? ' · ' : ''}{time}</> : null}</span>
      </button>
    </li>
  );
}

export const Rest = ({ count }: { readonly count: number }): ReactElement | null =>
  (count > LIST_ROWS ? <p className="ws-text ws-muted">{count - LIST_ROWS} more: narrow the filters or focus a record to see them.</p> : null);

function NeuralList<K extends string, N extends Drawn<K>>({ columns, nodes, selected, onSelect }: ViewProps<K, N>): ReactElement {
  return (
    <div className="ws-neural-list">
      {columns.kinds.map(kind => {
        const members = nodes.filter(node => node.kind === kind);
        if (!members.length) return null;
        /* What each is, where a group holds more than one kind of record and its name does not say it: "Commit 3f9a1c2" does. */
        const isMixed = new Set(members.map(node => node.word)).size > 1;
        const wordOf = ({ word, label }: N): string | null => (isMixed && word && !label.startsWith(word) ? word : null);
        return (
          <section key={kind} className="ws-neural-group" aria-label={`${columns.label(kind, members.length)}, ${members.length}`}>
            <h3 className="ws-subtitle">{columns.label(kind, members.length)} <span className="ws-muted">{members.length}</span></h3>
            {columns.about ? <p className="ws-row-meta">{columns.about(kind)}</p> : null}
            <ul className="ws-rows">
              {members.slice(0, LIST_ROWS).map(node => <RecordRow key={node.id} node={node} kind={wordOf(node)} selected={node.id === selected} onSelect={onSelect} />)}
            </ul>
            <Rest count={members.length} />
          </section>
        );
      })}
    </div>
  );
}

const DAY_MS = 86_400_000;
/* By the day each record came to be, newest first. A record that gives no time is listed apart: it is not dated by another's. */
function NeuralTimeline<K extends string, N extends Drawn<K>>({ columns, nodes, selected, onSelect }: ViewProps<K, N>): ReactElement {
  const { days, undated } = useMemo(() => timelineOf(nodes), [nodes]);
  const now = Date.now();
  const [today, yesterday] = [localDay(new Date(now).toISOString()), localDay(new Date(now - DAY_MS).toISOString())];
  const group = (name: string, members: readonly N[]): ReactElement => (
    <section key={name} className="ws-neural-group" aria-label={`${name}, ${members.length} ${members.length === 1 ? 'record' : 'records'}`}>
      <h3 className="ws-subtitle">{name} <span className="ws-muted">{members.length}</span></h3>
      <ol className="ws-rows">
        {members.slice(0, LIST_ROWS).map(node => <RecordRow key={node.id} node={node} kind={columns.label(node.kind)} selected={node.id === selected} onSelect={onSelect} />)}
      </ol>
      <Rest count={members.length} />
    </section>
  );
  return (
    <div className="ws-neural-list">
      {days.map(({ day, events }) => group(dayHeading(day, today, yesterday), events))}
      {undated.length ? group('No time recorded', undated) : null}
    </div>
  );
}

const VIEW_WORDS: Readonly<Record<View, string>> = Object.freeze({ map: 'Map', list: 'List', timeline: 'Timeline' });
function ViewSwitch({ view, onView }: { readonly view: View; readonly onView: (view: View) => void }): ReactElement {
  const label = useId();
  return (
    <div className="ws-field ws-neural-view">
      <span className="ws-field-label" id={label}>View</span>
      <div className="ws-toggles" role="group" aria-labelledby={label}>
        {VIEWS.map(one => <button key={one} type="button" className="ws-toggle" aria-pressed={view === one} onClick={() => onView(one)}>{VIEW_WORDS[one]}</button>)}
      </div>
    </div>
  );
}

/* The records in the view chosen. A search lists what it matched, and on the map stands it first, or marks it where it is on one that is fixed, and dims the rest. */
export function NeuralView<K extends string, N extends Drawn<K>>({ view, nodes, edges, path, lines, matches, fixed, ...shared }: ViewProps<K, N> & {
  readonly view: View; readonly edges: readonly WorkspaceEdge[]; readonly path: ReadonlySet<string> | null; readonly lines?: Lines | null; readonly matches: ReadonlySet<string> | null; readonly fixed?: Fixed<N>;
}): ReactElement {
  if (view === 'map') return <NeuralMap {...shared} nodes={nodes} edges={edges} lit={path ?? (matches?.size ? matches : null)} lines={lines} first={matches ?? NO_MATCHES} fixed={fixed} />;
  const listed = matches ? nodes.filter(one => matches.has(one.id)) : nodes;
  return view === 'list' ? <NeuralList {...shared} nodes={listed} /> : <NeuralTimeline {...shared} nodes={listed} />;
}
const NO_MATCHES: ReadonlySet<string> = new Set();

/* ---- Search and filters ------------------------------------------------------------------------------------------------ */

/* The search and the view, and the filters behind a button that says how many are set, so what they narrow is what the page shows first. */
export function NeuralFilters({ searchId, query, placeholder, onQuery, set, onClear, view, onView, children }: {
  readonly searchId: string; readonly query: string; readonly placeholder: string; readonly onQuery: (query: string) => void; readonly set: number; readonly onClear: () => void;
  readonly view: View; readonly onView: (view: View) => void; readonly children: ReactNode;
}): ReactElement {
  const more = useId();
  const [open, setOpen] = useState(false);
  return (
    <div className="ws-filters ws-filters-fold" role="search" aria-label="Narrow the records">
      <div className="ws-field ws-field-grow">
        <label className="ws-field-label" htmlFor={searchId}>Search</label>
        <input id={searchId} className="ws-input" type="search" value={query} placeholder={placeholder} onChange={event => onQuery(event.target.value)} />
      </div>
      <button type="button" className="ws-btn ws-btn-secondary ws-filters-toggle" aria-expanded={open} aria-controls={more} onClick={() => setOpen(now => !now)}>
        Filters{set ? ` (${set})` : ''}
      </button>
      <ViewSwitch view={view} onView={onView} />
      <div className="ws-filters-more" id={more} data-open={open ? 'true' : 'false'}>
        {children}
        {set || query ? <button type="button" className="ws-btn ws-btn-secondary" onClick={() => { onClear(); document.getElementById(searchId)?.focus(); }}>Clear filters</button> : null}
      </div>
    </div>
  );
}

export function Choice<T extends string>({ label, value, onChange, options }: {
  readonly label: string; readonly value: T; readonly onChange: (value: T) => void; readonly options: readonly { readonly value: T; readonly label: string }[];
}): ReactElement {
  const id = useId();
  return (
    <div className="ws-field">
      <label className="ws-field-label" htmlFor={id}>{label}</label>
      <select id={id} className="ws-select" value={value} onChange={event => onChange(event.target.value as T)}>
        {options.map(one => <option key={one.value} value={one.value}>{one.label}</option>)}
      </select>
    </div>
  );
}

/* Asks a kind for its plural. */
const MANY = 2;
/* Each kind of record, shown or not, with how many the other filters let through: a kind hidden keeps its count. */
export function KindToggles<K extends string>({ kinds, isShown, label, count, onToggle }: {
  readonly kinds: readonly K[]; readonly isShown: (kind: K) => boolean; readonly label: (kind: K, count: number) => string; readonly count: (kind: K) => number; readonly onToggle: (kind: K) => void;
}): ReactElement {
  const id = useId();
  return (
    <div className="ws-field ws-neural-kinds">
      <span className="ws-field-label" id={id}>Show</span>
      <div className="ws-toggles" role="group" aria-labelledby={id}>
        {kinds.map(kind => <button key={kind} type="button" className="ws-toggle" aria-pressed={isShown(kind)} onClick={() => onToggle(kind)}>{label(kind, MANY)} <b>{count(kind)}</b></button>)}
      </div>
    </div>
  );
}

/* How many of the records shown a search matched, once something is searched for. */
export function searchSaid(query: string, count: number, unopened = 0): string {
  if (!query.trim()) return '';
  const found = count ? `${count} ${count === 1 ? 'record matches' : 'records match'} the search.` : 'No record shown matches the search.';
  return unopened ? `${found} ${unopened} ${unopened === 1 ? 'repository is' : 'repositories are'} not opened, so ${unopened === 1 ? 'its' : 'their'} records are not searched.` : found;
}

/* ---- The detail of the record in focus -------------------------------------------------------------------------- */

const BASIS_LOOKS = Object.freeze({
  observed: Object.freeze({ tone: 'neutral', glyph: 'check' } as const), verified: Object.freeze({ tone: 'good', glyph: 'check' } as const),
  inferred: Object.freeze({ tone: 'pending', glyph: 'ring' } as const)
});
const BASIS_WORDS = Object.freeze({ observed: 'Observed', verified: 'Verified', inferred: 'Inferred' });

/* From when until when a relation was so, where its reader is told both; to the second, for a minute can hold several. */
function Held({ at, until }: Pick<WorkspaceEdge, 'at' | 'until'>): ReactElement | null {
  if (until === undefined) return at ? <>, <When at={at} /></> : null;
  if (!at && !until) return <>; from when is not said</>;
  return <>, {at ? <>from <When at={at} isExact /></> : null}{until ? <>{at ? ' ' : ''}until <When at={until} isExact /></> : null}</>;
}
/* What proves a relation, or for an inferred one the rule that made it: never one in the other's place. */
function Provenance({ edge }: { readonly edge: WorkspaceEdge }): ReactElement {
  return edge.rule
    ? <span className="ws-row-meta">By a rule, not a record: {edge.rule}</span>
    : <span className="ws-row-meta">Held by {recordWords(edge.evidence.record)}<Held at={edge.at} until={edge.until} /></span>;
}
/* How a relation is known: in an investigation by the line that the map draws for it, for there a sign says what can be relied on. */
function Known({ edge }: { readonly edge: WorkspaceEdge }): ReactElement {
  if (edge.until === undefined) return <StatusMark look={BASIS_LOOKS[edge.basis]}>{BASIS_WORDS[edge.basis]}</StatusMark>;
  return <span className="ws-neural-known"><span className="ws-neural-key-line" data-basis={edge.basis} aria-hidden="true" />{BASIS_WORDS[edge.basis]}</span>;
}
const wordsOf = (edge: WorkspaceEdge) => edge.words ?? relationWords(edge.relation);

function FactValue({ fact: [, value, as] }: { readonly fact: NodeFact }): ReactElement {
  if (as === 'time') return <When at={value} />;
  return as === 'code' ? <span className="ws-mono">{value}</span> : <>{value}</>;
}

/* What may be said of a record of an investigation, then what it is, and from when until when. */
function DetailLines({ node }: { readonly node: Drawn<string> }): ReactElement {
  const severity = graveOf(node);
  const mark = node.isConclusion ? <StatusChip look={node.look}>{node.status}</StatusChip> : <StatusMark look={node.look}>{node.status}</StatusMark>;
  return (
    <>
      {node.status || severity ? <p className="ws-neural-marks">{severity ? <SeverityMark severity={severity} /> : null}{node.status ? mark : null}</p> : null}
      <p className="ws-row-meta">{node.detail}{node.at || node.until ? <>{node.detail ? ' · ' : ''}<Lasted at={node.at} until={node.until} /></> : null}</p>
    </>
  );
}

export interface Relation { readonly edge: WorkspaceEdge; readonly other: Drawn<string>; readonly outward: boolean }
const RELATIONS_SHOWN = 30;

/* What one record is, each relation it has with what holds it, and the way to the record at its other end. */
export function RecordDetail({ kind, node, open, actions, relations, unlinked, nameOf, back, onBack, onSelect, children }: {
  readonly kind: string; readonly node: Drawn<string>; readonly open: ReactNode; readonly actions?: ReactNode; readonly relations: readonly Relation[]; readonly unlinked: string;
  readonly nameOf: (node: Drawn<string>) => string; readonly back: string; readonly onBack: () => void; readonly onSelect: (id: string) => void;
  /* What else the detail holds, given the way to choose a record from inside it. */
  readonly children?: (choose: (id: string) => void) => ReactNode;
}): ReactElement {
  const titleId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  /*
   * A record chosen here replaces the button pressed, and on a narrow screen one chosen anywhere takes the place of the
   * list it was chosen from: focus then goes to the heading of what opened. Beside a list, the row keeps it.
   */
  const moved = useRef(false);
  useEffect(() => {
    if (moved.current || !sideBySide()) {
      heading.current?.focus({ preventScroll: true });
      heading.current?.scrollIntoView({ block: 'center' });
    }
    moved.current = false;
  }, [node.id]);
  /* The record already in focus opens nothing new, so its heading takes the focus at once. */
  const choose = (id: string): void => {
    if (id === node.id) heading.current?.focus();
    else moved.current = true;
    onSelect(id);
  };
  const [allOf, setAllOf] = useState<string | null>(null);
  const shown = allOf === node.id ? relations : relations.slice(0, RELATIONS_SHOWN);
  const evidence = new Map(relations.filter(({ edge }) => !edge.rule).map(({ edge }) => [`${edge.evidence.record}/${edge.evidence.key}`, edge.evidence]));
  return (
    <aside className="ws-neural-detail" aria-labelledby={titleId}>
      <div className="ws-neural-back"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={onBack}>{back}</button></div>
      <p className="ws-caption">{kind}</p>
      <h3 className="ws-section-title" id={titleId} ref={heading} tabIndex={-1}>{node.label}</h3>
      {node.status === undefined
        ? <p className="ws-row-meta"><StatusMark look={node.look}>{node.detail}</StatusMark>{node.at ? <> · <When at={node.at} /></> : null}</p>
        : <DetailLines node={node} />}
      {open ? <div className="ws-actions">{open}</div> : null}
      {actions}
      {node.facts.length ? <dl className="ws-facts">{node.facts.map(fact => <Fact key={`${fact[0]}: ${fact[1]}`} label={fact[0]}><FactValue fact={fact} /></Fact>)}</dl> : null}
      <h4 className="ws-field-label">Relations ({relations.length})</h4>
      {relations.length ? (
        <ul className="ws-neural-relations">
          {shown.map(({ edge, other, outward }) => (
            <li key={edge.id}>
              <span><span className="ws-neural-relation">{outward ? wordsOf(edge).out : wordsOf(edge).back}:</span>{' '}
                <button type="button" className="ws-link-button" onClick={() => choose(other.id)}>{nameOf(other)}</button></span>
              <span className="ws-row-meta"><Known edge={edge} />{' · '}<Provenance edge={edge} /></span>
            </li>
          ))}
        </ul>
      ) : <p className="ws-text ws-muted">{unlinked}</p>}
      {shown.length < relations.length ? (
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => setAllOf(node.id)}>Show all {relations.length} relations</button></div>
      ) : null}
      {children?.(choose)}
      {node.ids.length || evidence.size ? (
        <details className="ws-ids">
          <summary>Identifiers and evidence</summary>
          <dl className="ws-facts">
            {[...node.ids, ...[...evidence.values()].slice(0, RELATIONS_SHOWN).map(one => [`Key of ${recordWords(one.record)}`, one.key] as const)].map(([label, value]) => (
              <Fact key={`${label} ${value}`} label={label}><span className="ws-mono ws-id-full">{value}</span> <CopyText text={value} label={`Copy the ${label.toLowerCase()}`} /></Fact>
            ))}
          </dl>
          {evidence.size > RELATIONS_SHOWN ? <p className="ws-text ws-muted">The keys of the first {RELATIONS_SHOWN} of {evidence.size} records that hold its relations.</p> : null}
        </details>
      ) : null}
    </aside>
  );
}

/* ---- How two records are joined --------------------------------------------------------------------------------- */

const plural = (count: number, one: string): string => `${count} ${count === 1 ? one : `${one}s`}`;
/*
 * The shortest way between a record and another one that is chosen here, step by step and each with what holds it. It is
 * looked for among recorded relations; inferred ones are asked for apart, and each says its rule. A way says how records
 * are joined and nothing else.
 */
export function PathTo<K extends string, N extends Drawn<K>>({ nodes, columns, choices, placeholder, toward, onToward, path, reading, byRule, onByRule, onSelect, wordOf, nameOf }: {
  readonly nodes: readonly N[]; readonly columns: Columns<K>; readonly choices: readonly N[];
  /* Said for none chosen; without it one always is. */
  readonly placeholder?: string;
  readonly toward: string | null; readonly onToward: (id: string | null) => void;
  readonly path: GraphPath<WorkspaceEdge> | null; readonly byRule: boolean; readonly onByRule: () => void; readonly onSelect: (id: string) => void;
  /* Whether more is still being read, so a record not here may yet come. */
  readonly reading: boolean;
  /* What a record is, and how it is told from its like. */
  readonly wordOf: (node: N) => string; readonly nameOf: (node: N) => string;
}): ReactElement {
  const id = useId();
  const byId = new Map(nodes.map(one => [one.id, one]));
  /* Looking among inferred relations too takes away the button pressed: focus goes to what it found, or to the words that it found nothing. */
  const found = useRef<HTMLElement | null>(null);
  const asked = useRef(byRule);
  useEffect(() => { if (byRule && !asked.current) found.current?.focus(); asked.current = byRule; }, [byRule]);
  const hold = (element: HTMLElement | null): void => { found.current = element; };
  const recorded = byRule ? 'Nothing read joins them, by a record or by a rule.' : 'No recorded relation joins them.';
  const absent = reading ? 'The record this address asks for is still being read.' : 'The record this address asks for is not in what was read, so how the two are joined is not known.';
  const known = toward !== null && byId.has(toward);
  /* A step the way its relation reads, whichever way the path walks it: "Recorded event is about the decision". */
  const stepText = (edge: WorkspaceEdge, source: N, target: N): string =>
    `${wordOf(source)} ${wordsOf(edge).step} ${wordOf(source) === wordOf(target) ? 'another' : 'the'} ${wordOf(target).toLowerCase()} (${BASIS_WORDS[edge.basis].toLowerCase()})`;
  return (
    <>
      <div className="ws-field">
        <label className="ws-field-label" htmlFor={id}>How it is joined to</label>
        <select id={id} className="ws-select" value={toward ?? ''} onChange={event => onToward(event.target.value || null)}>
          {placeholder ? <option value="">{placeholder}</option> : null}
          {columns.kinds.map(kind => {
            const members = choices.filter(one => one.kind === kind);
            return members.length ? (
              <optgroup key={kind} label={columns.label(kind, members.length)}>
                {members.slice(0, LIST_ROWS).map(one => <option key={one.id} value={one.id}>{nameOf(one)}</option>)}
                {members.length > LIST_ROWS ? <option disabled>{members.length - LIST_ROWS} more, not listed here</option> : null}
              </optgroup>
            ) : null;
          })}
        </select>
      </div>
      {toward && !path ? (
        <div className="ws-neural-read">
          <p className="ws-text ws-muted" role="status" ref={hold} tabIndex={-1}>{known ? recorded : absent}</p>
          {byRule || !known ? null : <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={onByRule}>Look among inferred relations too</button>}
        </div>
      ) : null}
      {path ? (
        <ol className="ws-neural-path" ref={hold} tabIndex={-1} aria-label={`Path in ${plural(path.edges.length, 'step')}`}>
          {path.nodeIds.map((one, at) => {
            const step = path.edges[at - 1];
            const node = byId.get(one);
            const source = step ? byId.get(step.source) : undefined, target = step ? byId.get(step.target) : undefined;
            return (
              <li key={one}>
                {step && source && target ? <><span className="ws-row-meta">{stepText(step, source, target)}</span><Provenance edge={step} /></> : null}
                <button type="button" className="ws-link-button" onClick={() => onSelect(one)}>{node ? `${wordOf(node)}: ${node.label}` : one}</button>
              </li>
            );
          })}
        </ol>
      ) : null}
    </>
  );
}

/* Back from a detail that took the views' place: to the row it was opened from, or to the search when it is not listed. */
export function returnTo(id: string | null, searchId: string): void {
  window.requestAnimationFrame(() => {
    const row = id ? document.querySelector<HTMLElement>(rowId(id)) : null;
    row?.scrollIntoView({ block: 'center' });
    (row ?? document.getElementById(searchId))?.focus({ preventScroll: Boolean(row) });
  });
}

/* ---- What the lines mean --------------------------------------------------------------------------------------------- */

const BASIS_MEANS = Object.freeze({
  observed: 'a field of one record names the other.', verified: 'a verification proves the link.', inferred: 'joined by the rule shown with it, not by a record.'
});
const FINGERS = '(pointer: coarse)';
/* `way` says what the lines of a way mean, where the map marks them. */
export function NeuralKey({ bases, view, way }: { readonly bases: readonly (keyof typeof BASIS_WORDS)[]; readonly view: View; readonly way?: string }): ReactElement {
  const hint = window.matchMedia(FINGERS).matches ? 'Drag sideways or with two fingers to move, pinch to zoom.' : 'Drag to move; Ctrl or Command with the wheel to zoom.';
  return (
    <p className="ws-text ws-muted ws-neural-key">
      {bases.map(one => <span key={one}><span className="ws-neural-key-line" data-basis={one} aria-hidden="true" /> {BASIS_WORDS[one]}: {BASIS_MEANS[one]}</span>)}
      {way && view === 'map' ? <span><span className="ws-neural-key-line" data-lit="way" aria-hidden="true" /> {way}</span> : null}
      {view === 'map' ? <span>{hint} The list and the timeline hold the same records for the keyboard.</span> : null}
    </p>
  );
}
