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
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent, ReactElement, ReactNode } from 'react';

import { dayHeading, localDay } from '../activity/activity-model.ts';
import type { Look } from '../assets/assets-model.ts';
import { Fact, StatusMark, When } from '../assets/AssetPages.tsx';
import { CopyText } from '../code-security/FindingsPage.tsx';
import { ZOOM, zoomAround, zoomStep } from './graph-camera.ts';
import type { CameraTarget } from './graph-camera.ts';
import { short } from './graph-model.ts';
import { VIEWS } from './neural-address.ts';
import type { View } from './neural-address.ts';
import { recordWords, relationWords } from './relationships-model.ts';
import { NODE_H, NODE_W, edgeLine, frameMap, layoutColumns, timelineOf } from './workspace-graph.ts';
import type { Columned, Columns, NodeFact, Size, WorkspaceEdge } from './workspace-graph.ts';

/* What is drawn of a record, whichever experience it is from. */
export type Drawn<K extends string> = Columned & {
  readonly kind: K; readonly detail: string; readonly look: Look; readonly facts: readonly NodeFact[]; readonly ids: readonly (readonly [string, string])[];
};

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

function NeuralMap<K extends string, N extends Drawn<K>>({ columns, nodes, edges, selected, lit, first, onSelect }: ViewProps<K, N> & {
  readonly edges: readonly WorkspaceEdge[]; readonly lit: ReadonlySet<string> | null; readonly first: ReadonlySet<string>;
}): ReactElement {
  const stage = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<Size | null>(null);
  const { camera, setCamera, dragging, handlers } = useCamera(stage, size, onSelect);
  const layout = useMemo(() => layoutColumns(nodes, columns, first), [nodes, columns, first]);
  const at = useMemo(() => new Map(layout.placed.map(one => [one.node.id, one])), [layout]);
  const box = useMemo(() => ({ ...layout.box, minY: layout.box.minY + HEAD_Y - NODE_H }), [layout]);
  /* A node chosen stands in the middle across, with what it hangs from and what hangs from it either side. */
  const chosen = selected ? at.get(selected) : undefined;
  const centre = chosen ? chosen.x + NODE_W * HALF : null;
  const frame = useCallback((whole: boolean): CameraTarget | null => (size ? frameMap(size, box, whole, centre) : null), [size, box, centre]);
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
  useEffect(() => { const next = frame(false); if (next) setCamera(next); }, [frame, setCamera]);

  const zoomBy = (factor: number): void => setCamera(now => zoomStep(now, factor));
  const width = size?.width ?? 0, height = size?.height ?? 0;
  const heads = columns.kinds.map(kind => ({ kind, placed: layout.placed.filter(one => one.node.kind === kind) })).filter(one => one.placed.length);
  return (
    <div className="ws-neural-stage" ref={stage} data-dragging={dragging ? 'true' : undefined}>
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
          {edges.map(edge => {
            const from = at.get(edge.source), to = at.get(edge.target);
            if (!from || !to) return null;
            const on = !lit || (lit.has(edge.source) && lit.has(edge.target));
            return <path key={edge.id} className="ws-neural-edge" data-basis={edge.basis} data-dim={on ? undefined : 'true'} d={edgeLine(from, to)} />;
          })}
          {layout.placed.map(({ node, x, y }) => (
            <g key={node.id} className="ws-neural-node" data-node={node.id} data-tone={node.look.tone} data-selected={node.id === selected ? 'true' : undefined}
              data-dim={lit && !lit.has(node.id) ? 'true' : undefined} data-match={first.has(node.id) ? 'true' : undefined} transform={`translate(${x} ${y})`}>
              <title>{`${node.label}\n${node.detail}`}</title>
              <rect className="ws-neural-box" width={NODE_W} height={NODE_H} rx={8} />
              <rect className="ws-neural-tone" width={4} height={TONE_H} x={8} y={8} rx={2} />
              <text className="ws-neural-label" x={20} y={18}>{short(node.label, LABEL_CHARS)}</text>
              <text className="ws-neural-sub" x={20} y={34}>{short(node.detail, DETAIL_CHARS)}</text>
            </g>
          ))}
        </g>
      </svg>
    </div>
  );
}

/* ---- The list and the timeline: the same records, each a button that focuses it --------------------------------------- */

/* The most a group shows at once; narrowing or focusing shows the rest. */
export const LIST_ROWS = 200;
const rowId = (id: string): string => `[data-record="${CSS.escape(id)}"]`;

function RecordRow<K extends string>({ node, kind, selected, onSelect }: { readonly node: Drawn<K>; readonly kind: string | null; readonly selected: boolean; readonly onSelect: (id: string) => void }): ReactElement {
  return (
    <li>
      <button type="button" className="ws-row-button ws-neural-row" data-tone={node.look.tone} data-record={node.id} aria-pressed={selected} onClick={() => onSelect(node.id)}>
        <span className="ws-finding-line"><StatusMark look={node.look}>{node.label}</StatusMark></span>
        <span className="ws-row-meta">{kind ? `${kind} · ` : ''}{node.detail}{node.at ? <> · <When at={node.at} /></> : null}</span>
      </button>
    </li>
  );
}

const Rest = ({ count }: { readonly count: number }): ReactElement | null =>
  (count > LIST_ROWS ? <p className="ws-text ws-muted">{count - LIST_ROWS} more: narrow the filters or focus a record to see them.</p> : null);

function NeuralList<K extends string, N extends Drawn<K>>({ columns, nodes, selected, onSelect }: ViewProps<K, N>): ReactElement {
  return (
    <div className="ws-neural-list">
      {columns.kinds.map(kind => {
        const members = nodes.filter(node => node.kind === kind);
        if (!members.length) return null;
        return (
          <section key={kind} className="ws-neural-group" aria-label={`${columns.label(kind, members.length)}, ${members.length}`}>
            <h3 className="ws-subtitle">{columns.label(kind, members.length)} <span className="ws-muted">{members.length}</span></h3>
            <ul className="ws-rows">
              {members.slice(0, LIST_ROWS).map(node => <RecordRow key={node.id} node={node} kind={null} selected={node.id === selected} onSelect={onSelect} />)}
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

/* The records in the view chosen. A search lists what it matched, and on the map stands it first and dims the rest. */
export function NeuralView<K extends string, N extends Drawn<K>>({ view, nodes, edges, path, matches, ...shared }: ViewProps<K, N> & {
  readonly view: View; readonly edges: readonly WorkspaceEdge[]; readonly path: ReadonlySet<string> | null; readonly matches: ReadonlySet<string> | null;
}): ReactElement {
  if (view === 'map') return <NeuralMap {...shared} nodes={nodes} edges={edges} lit={path ?? (matches?.size ? matches : null)} first={matches ?? NO_MATCHES} />;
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
export const BASIS_WORDS = Object.freeze({ observed: 'Observed', verified: 'Verified', inferred: 'Inferred' });

/* What proves a relation, or for an inferred one the rule that made it: never one in the other's place. */
export function Provenance({ edge }: { readonly edge: WorkspaceEdge }): ReactElement {
  return edge.rule
    ? <span className="ws-row-meta">By a rule, not a record: {edge.rule}</span>
    : <span className="ws-row-meta">Held by {recordWords(edge.evidence.record)}{edge.at ? <>, <When at={edge.at} /></> : null}</span>;
}

function FactValue({ fact: [, value, as] }: { readonly fact: NodeFact }): ReactElement {
  if (as === 'time') return <When at={value} />;
  return as === 'code' ? <span className="ws-mono">{value}</span> : <>{value}</>;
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
      <p className="ws-row-meta"><StatusMark look={node.look}>{node.detail}</StatusMark>{node.at ? <> · <When at={node.at} /></> : null}</p>
      {open ? <div className="ws-actions">{open}</div> : null}
      {actions}
      {node.facts.length ? <dl className="ws-facts">{node.facts.map(fact => <Fact key={`${fact[0]}: ${fact[1]}`} label={fact[0]}><FactValue fact={fact} /></Fact>)}</dl> : null}
      <h4 className="ws-field-label">Relations ({relations.length})</h4>
      {relations.length ? (
        <ul className="ws-neural-relations">
          {shown.map(({ edge, other, outward }) => (
            <li key={edge.id}>
              <span><span className="ws-neural-relation">{outward ? relationWords(edge.relation).out : relationWords(edge.relation).back}:</span>{' '}
                <button type="button" className="ws-link-button" onClick={() => choose(other.id)}>{nameOf(other)}</button></span>
              <span className="ws-row-meta"><StatusMark look={BASIS_LOOKS[edge.basis]}>{BASIS_WORDS[edge.basis]}</StatusMark>{' · '}<Provenance edge={edge} /></span>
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
export function NeuralKey({ bases, view }: { readonly bases: readonly (keyof typeof BASIS_WORDS)[]; readonly view: View }): ReactElement {
  const hint = window.matchMedia(FINGERS).matches ? 'Drag sideways or with two fingers to move, pinch to zoom.' : 'Drag to move; Ctrl or Command with the wheel to zoom.';
  return (
    <p className="ws-text ws-muted ws-neural-key">
      {bases.map(one => <span key={one}><span className="ws-neural-key-line" data-basis={one} aria-hidden="true" /> {BASIS_WORDS[one]}: {BASIS_MEANS[one]}</span>)}
      {view === 'map' ? <span>{hint} The list and the timeline hold the same records for the keyboard.</span> : null}
    </p>
  );
}
