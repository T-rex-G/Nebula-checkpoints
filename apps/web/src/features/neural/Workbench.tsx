/*
 * The one frame that Neural's sources are looked at in: what is asked about, a row of tools, the answer in a line, the
 * stage with the map, the list or the timeline, what stands beside it, and the time under it. A source says what there
 * is to draw and to say (NeuralPage.tsx, Investigation.tsx); how it is looked at is one state, kept in the address.
 *
 * It fills the window under the workspace's bar. Beside the stage stands the record chosen, what the whole comes to, or
 * what the signs mean, as wide as the reader drags it; on a narrow screen that comes from below, over two fifths of the
 * window or nine tenths of it, and what it leaves is the stage's, so nothing lies under it. Enlarged, the frame takes the
 * whole window; Escape gives it back.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent, MouseEvent, PointerEvent, ReactElement, ReactNode, RefObject } from 'react';

import { NO_GROUPS, groupsOf, joinedOf, lineWords, opened, standsFor, turned } from './bench-model.ts';
import type { BenchNode, Column, Folds, GroupBy, Groups, Happening, Lanes, Telling } from './bench-model.ts';
import { SIDE, keepLayout, readKept } from './bench-kept.ts';
import { Choice, IconButton, Panel, Segments, ToolIcon, useMedia } from './bench-parts.tsx';
import type { Option } from './bench-parts.tsx';
import { Details, Join, Legend, wordsOf } from './Inspector.tsx';
import type { Said } from './Inspector.tsx';
import { NO_PLACES, drawingOf, placesOf } from './map-layout.ts';
import type { Places } from './map-layout.ts';
import { MapStage } from './MapStage.tsx';
import type { Framed, Strong } from './MapStage.tsx';
import { VIEWS } from './neural-address.ts';
import type { Looked, View } from './neural-address.ts';
import { RecordList, RecordTimeline } from './RecordViews.tsx';
import { around } from './investigation-graph.ts';
import type { Basis } from './relationships-model.ts';
import { MomentChoices, TimeBar } from './TimeBar.tsx';
import type { Happened, Past } from './TimeBar.tsx';
import { pathBetween, relationsOf, searchNodes } from './workspace-graph.ts';
import type { WorkspaceEdge } from './workspace-graph.ts';

const ALL = 'all';
const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;

/* From this width what stands beside the stage does; below it, it comes from below (neural.css says the same). And from this one all choices stand in the row of tools. */
const BESIDE = '(min-width: 960px)';
const ROOMY = 1400;
export const sideBySide = (): boolean => window.matchMedia(BESIDE).matches;
const store = (): Storage | null => { try { return window.localStorage; } catch { return null; } };
/* The view that the address names; or the one that the reader chose last; or the map. */
export function useView(named: View | null): View {
  const [last] = useState(() => readKept(store()).view);
  return named ?? last ?? 'map';
}

/* ---- What a source gives ---- */

export interface Told<N extends BenchNode> {
  /* What the places on the map belong to: under another they are given out anew. */
  readonly key: string;
  /* The records that are looked at, in the order each lane tells them, and what joins them; and those of any other moment too, so that each keeps its place whichever moment is looked at. */
  readonly nodes: readonly N[];
  readonly edges: readonly WorkspaceEdge[];
  readonly ever: readonly N[];
  /* All that is known of the record chosen, whether or not it is among those looked at. */
  readonly pool: { readonly nodes: readonly N[]; readonly edges: readonly WorkspaceEdge[] };
  readonly lanes: Lanes;
  readonly columns: readonly Column[];
  readonly tellingBy: (by: GroupBy | null) => Telling;
  readonly beside: (id: string) => string | null;
  /* Where the way from a record leads to, unless another is chosen; and what a map of nothing chosen begins at. */
  readonly rootOf: (node: N | null) => string | null;
  /* The records that stand out while nothing is chosen, or null where all do. */
  readonly standing: ReadonlySet<string> | null;
  readonly isCompared: boolean;
}
export interface BenchProps<N extends BenchNode> {
  readonly source: string;
  readonly name: string;
  readonly titleId: string;
  readonly head: ReactNode;
  readonly notices?: ReactNode;
  readonly looked: Looked;
  readonly look: (next: Partial<Looked>) => void;
  readonly told: Told<N>;
  readonly placeholder: string;
  readonly filters: { readonly set: number; readonly onClear: () => void; readonly body: ReactNode };
  readonly groupings: readonly Option<GroupBy>[];
  /* What it comes to, in a line; how much is not known, and whether some of that has to be read before the rest is believed; and all of that in full. */
  readonly answer: string;
  readonly unknown: { readonly count: number; readonly first: readonly string[] };
  readonly summary: ReactNode;
  readonly aside?: ReactNode;
  readonly legend: { readonly bases: readonly Basis[]; readonly more: ReactNode };
  readonly nothing: string;
  readonly time: { readonly past: Past | null; readonly note: ReactNode; readonly events: readonly Happened[]; readonly onEvent?: (one: Happened) => void };
  readonly timeline: { readonly entriesOf: (nodes: readonly N[]) => readonly Happening<N>[]; readonly onMoment: ((at: string) => void) | null };
  readonly saidOf: (node: N) => Said;
  readonly nameOf: (node: N) => string;
  readonly isReading: boolean;
  /* What choosing a record brings beside showing it, as opening a repository does. */
  readonly onChoose?: (node: N) => void;
  /* Why the record of the address is not here. */
  readonly missing: string;
}

/* ---- The frame, whatever is in it ---- */

/* Enlarged, the frame is all that there is: what lies behind it takes neither the keyboard nor a screen reader. A dialog opened over it does. */
const besideAll = (one: HTMLElement): readonly HTMLElement[] => {
  const { parentElement } = one;
  if (!parentElement || one === document.body) return [];
  const others = [...parentElement.children].filter((other): other is HTMLElement => other !== one && other instanceof HTMLElement && !other.inert && !(other instanceof HTMLDialogElement));
  return [...others, ...besideAll(parentElement)];
};
function useAlone(frame: RefObject<HTMLElement | null>, isAlone: boolean): void {
  useEffect(() => {
    if (!isAlone || !frame.current) return undefined;
    const behind = besideAll(frame.current);
    const quiet = (is: boolean): void => behind.forEach(one => { Object.assign(one, { inert: is }); });
    quiet(true);
    return () => quiet(false);
  }, [frame, isAlone]);
}
/* The head and what is read, before there is anything to look at and where there is nothing. */
export const BenchFrame = ({ source, titleId, head, children }: { readonly source: string; readonly titleId: string; readonly head: ReactNode; readonly children: ReactNode }): ReactElement => (
  <section className="ws-bench" data-source={source} data-empty="true" aria-labelledby={titleId}>
    <div className="ws-bench-head">{head}</div>
    <div className="ws-bench-empty">{children}</div>
  </section>
);

/* ---- What is drawn ---- */

const NONE: readonly never[] = Object.freeze([]);
interface Drawn<N extends BenchNode> {
  readonly nodes: readonly N[]; readonly node: N | null; readonly isHere: boolean; readonly groups: Groups; readonly folds: Folds; readonly mapKey: string; readonly from: string | null;
  readonly matches: ReadonlySet<string> | null;
}
function useDrawn<N extends BenchNode>({ told, looked }: Pick<BenchProps<N>, 'told' | 'looked'>) {
  const { nodes: seen, ever, edges, pool, tellingBy, columns, beside, key, rootOf, standing } = told, { node: chosenId, near, group, folds, query, toward, byRule } = looked;
  const here = seen.find(one => one.id === chosenId) ?? null, node = here ?? pool.nodes.find(one => one.id === chosenId) ?? null, isHere = here !== null;
  const close = useMemo(() => (isHere && chosenId && near !== ALL ? around(edges, chosenId, Number(near)) : null), [isHere, chosenId, near, edges]);
  const nodes = useMemo(() => (close ? seen.filter(one => close.has(one.id)) : seen), [seen, close]);
  const matches = useMemo(() => (query.trim() ? searchNodes(nodes, query) : null), [nodes, query]);
  const telling = useMemo(() => tellingBy(group), [tellingBy, group]);
  const wide = useMemo(() => (close ? ever.filter(one => close.has(one.id)) : ever), [ever, close]);
  const groups = useMemo(() => (wide.length ? groupsOf(wide, telling) : NO_GROUPS), [wide, telling]);
  /* The places given out so far: a newer answer adds to them, and what is over leaves its own empty. */
  const mapKey = [key, group, close && `${near} ${chosenId}`].join(' '), given = useRef<{ readonly key: string; readonly places: Places }>({ key: '', places: NO_PLACES });
  const places = useMemo(() => {
    const next = placesOf(wide, columns, groups, beside, given.current.key === mapKey ? given.current.places : NO_PLACES);
    given.current = { key: mapKey, places: next };
    return next;
  }, [wide, columns, groups, beside, mapKey]);
  const drawing = useMemo(() => drawingOf(nodes, columns, groups, folds, places), [nodes, columns, groups, folds, places]);

  /* The way is told among what is looked at, and of a record that is not there among all that is kept. */
  const ground = isHere ? told : pool, root = rootOf(node), from = toward ?? root;
  const way = useMemo(() => {
    if (!node || !from || node.id === from) return null;
    return pathBetween(ground.nodes, ground.edges, from, node.id) ?? (byRule ? pathBetween(ground.nodes, ground.edges, from, node.id, true) : null);
  }, [ground, node, from, byRule]);
  const stands = useMemo(() => { const onMap = new Set(drawing.cards.map(one => one.key)); return (id: string): string | null => { const card = standsFor(id, groups, folds); return onMap.has(card) ? card : null; }; }, [drawing, groups, folds]);
  const lines = useMemo(() => joinedOf(edges, stands), [edges, stands]);
  const cardsOf = useCallback((ids: Iterable<string>): ReadonlySet<string> => new Set([...ids].flatMap(id => stands(id) ?? [])), [stands]);
  /* What stands out: the record chosen with what is joined to it and the way, or what the source has stand out while nothing is chosen. */
  const lit = useMemo(() => {
    if (isHere && chosenId) return cardsOf([...around(edges, chosenId, 1), ...way?.nodeIds ?? NONE]);
    return standing ? cardsOf(standing) : null;
  }, [isHere, chosenId, edges, way, standing, cardsOf]);
  const { strong, tabs } = useMemo(() => {
    const held = new Map<string, Strong>(), said = new Map<string, WorkspaceEdge[]>();
    if (!isHere || !chosenId) return { strong: held, tabs: new Map<string, string>() };
    const steps = new Map((way?.edges ?? NONE).map((edge, at) => [edge.id, way?.nodeIds[at] ?? ''] as const)), own = stands(chosenId);
    lines.forEach(line => {
      const ofWay = line.edges.filter(edge => steps.has(edge.id)), ofIt = line.edges.filter(edge => edge.source === chosenId || edge.target === chosenId);
      if (!ofWay.length && !ofIt.length) return;
      held.set(line.key, ofWay.length ? 'way' : 'own');
      /* The name stands at the end that is further from the record chosen. */
      const [first] = ofWay, end = ofIt.length ? [line.source, line.target].find(card => card !== own) : first && stands(steps.get(first.id) ?? '');
      if (end) said.set(end, [...said.get(end) ?? NONE, ...ofIt.length ? ofIt : ofWay]);
    });
    const outward = (edge: WorkspaceEdge): string => { const far = edge.source === chosenId || edge.target === chosenId ? edge.target !== chosenId : steps.get(edge.id) === edge.target; return far ? wordsOf(edge).out : wordsOf(edge).back; };
    return { strong: held, tabs: new Map([...said].map(([card, those]) => [card, lineWords({ edges: those }, outward)] as const)) };
  }, [isHere, chosenId, way, lines, stands]);
  const found = useMemo(() => {
    if (!matches) return null;
    const held = new Map<string, number>();
    [...matches].forEach(id => { const card = stands(id); if (card) held.set(card, (held.get(card) ?? 0) + 1); });
    return held;
  }, [matches, stands]);
  const drawn: Drawn<N> = { nodes, node, isHere, groups, folds, mapKey, from, matches };
  return { ...drawn, drawing, lines, lit, strong, tabs, found, way, ground, root: root === null ? null : stands(root), chosen: isHere && chosenId ? stands(chosenId) : null };
}

/* ---- What stands beside the stage ---- */

type Tab = 'details' | 'summary' | 'legend';
const TABS: readonly (readonly [Tab, string])[] = Object.freeze([['details', 'Details'], ['summary', 'Summary'], ['legend', 'Legend']]);
type Sheet = 'low' | 'high';
const LOW = 0.4;
const HIGH = 0.9;
const SHEETS: Readonly<Record<Sheet, number>> = Object.freeze({ low: LOW, high: HIGH });
/* Dragged below this much of the window, what came from below is put away. */
const PUT_AWAY = 0.2;
const DRAG_SLOP = 6;

/* The handle of what comes from below: dragged it follows the finger and settles at one of its heights, pressed it goes to the other. */
function Handle({ sheet, onSheet, onClose, onDrag }: { readonly sheet: Sheet; readonly onSheet: (sheet: Sheet) => void; readonly onClose: () => void; readonly onDrag: (share: number | null) => void }): ReactElement {
  const from = useRef<number | null>(null), last = useRef<number | null>(null), wasDragged = useRef(false);
  const share = (event: PointerEvent): number => 1 - event.clientY / window.innerHeight;
  const settle = (): void => {
    const to = last.current;
    [from.current, last.current] = [null, null];
    onDrag(null);
    if (to === null) return;
    if (to < PUT_AWAY) onClose(); else onSheet(Math.abs(to - SHEETS.low) < Math.abs(to - SHEETS.high) ? 'low' : 'high');
  };
  return (
    <button type="button" className="ws-bench-handle" aria-label={sheet === 'low' ? 'Make the details higher' : 'Make the details lower'}
      onPointerDown={event => { wasDragged.current = false; from.current = event.clientY; event.currentTarget.setPointerCapture(event.pointerId); }}
      onPointerMove={event => { if (from.current === null || (last.current === null && Math.abs(event.clientY - from.current) < DRAG_SLOP)) return; last.current = share(event); onDrag(last.current); }}
      onPointerUp={() => { wasDragged.current = last.current !== null; settle(); }} onPointerCancel={settle}
      /* A drag of the mouse ends in a click, and one of a finger does not; a key's click has no count. */
      onClick={event => { if (!(wasDragged.current && event.detail)) onSheet(sheet === 'low' ? 'high' : 'low'); }}><span /></button>
  );
}

const STEP = 24;
/* The edge between the stage and what stands beside it, moved by a pointer or by the arrow keys. */
function Edge({ side, onSide, onRest }: { readonly side: number; readonly onSide: (side: number) => void; readonly onRest: () => void }): ReactElement {
  const held = useRef<{ readonly x: number; readonly side: number } | null>(null);
  const to = (next: number): void => onSide(Math.max(SIDE.least, Math.min(SIDE.most, Math.round(next))));
  const keys: Readonly<Partial<Record<string, number>>> = { ArrowLeft: side + STEP, ArrowRight: side - STEP, Home: SIDE.most, End: SIDE.least };
  const rest = (): void => { if (held.current) { held.current = null; onRest(); } };
  return (
    <div className="ws-bench-edge" role="separator" aria-orientation="vertical" aria-label="How wide the details are" aria-valuemin={SIDE.least} aria-valuemax={SIDE.most} aria-valuenow={side} tabIndex={0}
      onPointerDown={event => { held.current = { x: event.clientX, side }; event.currentTarget.setPointerCapture(event.pointerId); }}
      onPointerMove={event => { if (held.current) to(held.current.side + held.current.x - event.clientX); }} onPointerUp={rest} onPointerCancel={rest}
      onKeyDown={event => { const next = keys[event.key]; if (next !== undefined) { event.preventDefault(); to(next); } }} onKeyUp={event => { if (keys[event.key] !== undefined) onRest(); }} />
  );
}

/* ---- The frame with all that is in it ---- */

const VIEW_WORDS: Readonly<Record<View, string>> = Object.freeze({ map: 'Map', list: 'List', timeline: 'Timeline' });
const VIEW_CHOICES = VIEWS.map(value => ({ value, label: VIEW_WORDS[value], tool: value } as const));

export function Workbench<N extends BenchNode>(props: BenchProps<N>): ReactElement {
  const { source, name, titleId, head, notices, looked, look, told, placeholder, filters, groupings, answer, unknown, summary, aside, legend, nothing, time, timeline, saidOf, nameOf, isReading, onChoose, missing } = props;
  const drawn = useDrawn({ told, looked }), { nodes, node, groups, folds, matches, chosen, ground, from } = drawn;
  const frame = useRef<HTMLElement>(null), enlarge = useRef<HTMLButtonElement>(null), search = useRef<HTMLInputElement>(null), details = useRef<HTMLButtonElement>(null);
  const [side, setSide] = useState(() => readKept(store()).side), view = useView(looked.view);
  /* What stands beside the stage, and what does when it is opened again with nothing chosen. */
  const [tab, setTab] = useState<Tab | null>(() => (looked.node ? 'details' : null)), [last, setLast] = useState<Exclude<Tab, 'details'>>('summary');
  const [sheet, setSheet] = useState<Sheet>('low'), [dragged, setDragged] = useState<number | null>(null);
  const [said, setSaid] = useState('');
  const isBeside = useMedia(BESIDE), isRoomy = useMedia(`(min-width: ${tab ? ROOMY + side : ROOMY}px)`), ids = { search: useId(), side: useId() };
  const camera = useRef<Framed | null>(null), kept = useCallback((): Framed | null => camera.current, []), keep = useCallback((framed: Framed): void => { camera.current = framed; }, []);
  useAlone(frame, looked.isWide);

  const show = (next: Tab): void => { setTab(next); if (next !== 'details') setLast(next); };
  /* The record that an address names is brought into sight once it is there: what it is folded into is opened for it. */
  const isFound = node !== null, sought = useRef<string | null>(looked.node);
  useEffect(() => {
    if (!isFound || !looked.node || sought.current !== looked.node) return;
    sought.current = null;
    const next = opened(folds, groups, [looked.node]);
    if (next !== folds) look({ folds: next });
  }, [isFound, looked.node, folds, groups, look]);

  const choose = useCallback((id: string): void => {
    const next = told.pool.nodes.find(one => one.id === id) ?? told.nodes.find(one => one.id === id);
    look({ node: id, toward: null, byRule: false, folds: opened(folds, groups, [id]) });
    setTab('details');
    if (!next) return;
    setSaid(`Chosen: ${next.word.toLowerCase()} ${next.label}.${sideBySide() ? ' Press it again to go to its details.' : ''}`);
    onChoose?.(next);
  }, [told, folds, groups, look, onChoose]);
  const heading = (): HTMLElement | null => frame.current?.querySelector<HTMLElement>('.ws-neural-title') ?? null;
  /* The record chosen already, pressed again, leads to its details, which come after all that is on the stage. */
  const press = (id: string): void => { if (id !== looked.node) { choose(id); return; } if (tab === 'details') heading()?.focus(); else show('details'); };
  const turn = (key: string): void => look({ folds: turned(folds, key) });
  /* The focus goes back to where the record stands, or to the search where it stands nowhere. */
  const goBack = (id: string | null): void => {
    window.requestAnimationFrame(() => {
      const own = id ? frame.current?.querySelector<HTMLElement>(`[data-record="${CSS.escape(id)}"],[data-spot="${CSS.escape(id)}"]`) : null;
      own?.scrollIntoView({ block: 'nearest' });
      (own ?? search.current)?.focus({ preventScroll: true });
    });
  };
  const letGo = (): void => { look({ node: null, toward: null, byRule: false, near: ALL }); if (tab === 'details') setTab(null); setSaid('Nothing is chosen.'); };
  const close = (): void => { setTab(null); if (tab === 'details' && node) goBack(chosen ?? node.id); else details.current?.focus(); };
  const widen = (isWide: boolean): void => look({ isWide });
  const keys = (event: KeyboardEvent): void => {
    if (event.key !== 'Escape' || event.defaultPrevented) return;
    if (looked.isWide) { widen(false); enlarge.current?.focus(); }
    else if (tab && event.target instanceof Element && event.target.closest('.ws-bench-side')) close();
  };
  const clear = (): void => { filters.onClear(); look({ query: '' }); search.current?.focus(); };

  /* ---- The row of tools ---- */
  const grouping = groupings.length > 1 ? <Choice isInline label="Group by" value={looked.group ?? groupings[0]?.value ?? 'asset'} options={groupings} onChange={value => look({ group: value === groupings[0]?.value ? null : value, folds: { from: 'usual', turned: [] } })} /> : null;
  const folding = groups.all.size ? (
    <div className="ws-neural-actions">
      <button type="button" className="ws-neural-button" onClick={() => look({ folds: { from: 'none', turned: [] } })}>Open every group</button>
      <button type="button" className="ws-neural-button" onClick={() => look({ folds: { from: 'all', turned: [] } })}>Fold every group</button>
    </div>
  ) : null;
  const moments = time.past?.steps.length ? <MomentChoices {...time.past} /> : null;
  const isSet = filters.set > 0 || Boolean(looked.query);
  const count = matches?.size ?? 0, isFilled = nodes.length > 0;
  const line = matches ? `${count ? plural(count, 'record matches', 'records match') : 'No record matches'} the search.` : answer;
  const listed = matches ? nodes.filter(one => matches.has(one.id)) : nodes;
  const entries = useMemo(() => (view === 'timeline' ? timeline.entriesOf(listed) : NONE), [view, timeline, listed]);
  const relations = useMemo(() => (node ? relationsOf(ground.nodes, ground.edges, node.id) : NONE), [ground, node]);

  const stage: Readonly<Record<View, () => ReactElement>> = {
    map: () => <MapStage name={name} {...drawn} kept={kept} onKeep={keep} matches={drawn.found} isTouched={looked.node !== null} onPress={press} onTurn={turn} onLeave={letGo} />,
    list: () => <div className="ws-bench-scroll"><RecordList nodes={listed} lanes={told.lanes} groups={groups} folds={folds} isSearched={matches !== null} isCompared={told.isCompared} chosen={looked.node} onPress={press} onTurn={turn} /></div>,
    timeline: () => <div className="ws-bench-scroll"><RecordTimeline entries={entries} undated={told.isCompared ? NONE : listed.filter(one => !one.at && !one.until)} chosen={looked.node} onPress={press} onMoment={timeline.onMoment} /></div>
  };
  const beside: Readonly<Record<Tab, () => ReactElement>> = {
    details: () => (node ? (
      <Details node={node} said={saidOf(node)} isHere={drawn.isHere} relations={relations} nameOf={nameOf} near={looked.near} onNear={near => look({ near })} takesFocus={!isBeside} onChoose={choose} onLeave={() => { letGo(); goBack(node.id); }}
        join={<Join nodes={ground.nodes} lanes={told.lanes} nameOf={nameOf} node={node} from={from === node.id ? null : from} onFrom={id => look({ toward: id === told.rootOf(node) ? null : id, byRule: false })} path={drawn.way} byRule={looked.byRule} onByRule={() => look({ byRule: true })}
          isReading={isReading} onChoose={id => { if (id !== node.id) choose(id); }} />} />
    ) : <p className="ws-text ws-muted">Nothing is chosen. Press a record to see how it is known, what it is joined to, and where the evidence is.</p>),
    summary: () => <div className="ws-neural-detail">{summary}</div>, legend: () => <Legend bases={legend.bases} isPast={time.past !== null} more={legend.more} />
  };
  const isLow = !isBeside && tab !== null, share = dragged ?? SHEETS[sheet];
  const style = { '--ws-side': `${side}px`,...(isLow && { '--ws-sheet': share }) } as CSSProperties;
  const isUnder = isLow && sheet === 'high' && dragged === null;
  return (
    <section className="ws-bench" data-source={source} data-view={view} data-wide={looked.isWide || undefined} data-side={tab ?? undefined} data-sheet={isLow ? sheet : undefined} data-dragged={dragged === null ? undefined : 'true'} aria-labelledby={titleId} ref={frame} style={style}
      onKeyDown={keys}>
      <div className="ws-bench-head" inert={isUnder}>{head}</div>
      <div className="ws-bench-main" inert={isUnder}>
        {notices}
        <div className="ws-bench-tools" role="search" aria-label={`Look through ${name}`}>
          <div className="ws-bench-search">
            <ToolIcon tool="search" /><label className="ws-sr" htmlFor={ids.search}>Search</label>
            <input id={ids.search} ref={search} className="ws-input" type="search" value={looked.query} placeholder={placeholder} onChange={event => look({ query: event.target.value })} />
          </div>
          <Panel name="Filters" isOn={filters.set > 0} face={<><ToolIcon tool="filter" /><span>Filters</span>{filters.set ? <b>{filters.set}</b> : null}</>}>
            {filters.body}
            {isRoomy ? null : <>{grouping}{moments}</>}
            {folding}
            {isSet ? <button type="button" className="ws-neural-button" onClick={clear}>Clear filters</button> : null}
          </Panel>
          {isRoomy ? <>{grouping}{moments}</> : null}
          <Segments name="View" value={view} options={VIEW_CHOICES} onChange={next => { look({ view: next }); keepLayout(store(), { view: next }); }} />
          <IconButton buttonRef={details} tool="details" name={tab ? 'Close the details' : 'Open the details'} expands={tab !== null} controls={ids.side} onPress={() => { if (tab) close(); else show(node ? 'details' : last); }} />
          <IconButton buttonRef={enlarge} tool={looked.isWide ? 'reduce' : 'enlarge'} name={looked.isWide ? 'Leave the enlarged view' : 'Enlarge'} isPressed={looked.isWide} onPress={() => widen(!looked.isWide)} />
        </div>
        <div className="ws-bench-line">
          <p className="ws-bench-answer" role="status">{line}</p>
          {aside}
          <button type="button" className="ws-neural-button" data-tone={unknown.first.length ? 'warning' : undefined} aria-expanded={tab === 'summary'} aria-controls={ids.side} onClick={() => { if (tab === 'summary') close(); else show('summary'); }}>
            {unknown.count ? <>Not known <b>{unknown.count}</b></> : 'Summary'}</button>
          <button type="button" className="ws-neural-button ws-bench-key" aria-expanded={tab === 'legend'} aria-controls={ids.side} onClick={() => { if (tab === 'legend') close(); else show('legend'); }}>Legend</button>
        </div>
        {/* What has to be known before the rest is believed lies open, until the reader folds it. */}
        {unknown.first.length ? (
          <details className="ws-ids ws-bench-first" data-tone="warning" open>
            <summary>Read this first</summary>
            <ul className="ws-list" tabIndex={0} aria-label="Read this first">{unknown.first.map(one => <li key={one}>{one}</li>)}</ul>
          </details>
        ) : null}
        <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
        <div className="ws-bench-stage">
          <div className="ws-contents" role="status">
            {looked.node && !node && !isReading ? <p className="ws-bench-note">{missing} <button type="button" className="ws-neural-button" onClick={() => { letGo(); search.current?.focus(); }}>Go on without it</button></p> : null}
          </div>
          {isFilled ? stage[view]() : <div className="ws-bench-none"><p className="ws-text">{nothing}</p>{isSet ? <button type="button" className="ws-neural-button" onClick={clear}>Clear filters</button> : null}</div>}
        </div>
        <TimeBar past={time.past} note={time.note} events={time.events} chosen={time.past ? looked.at : looked.node} onEvent={one => { if (time.onEvent) time.onEvent(one); else choose(one.key); }} />
      </div>
      {tab ? (
        <>
          {isBeside ? <Edge side={side} onSide={setSide} onRest={() => keepLayout(store(), { side })} /> : null}
          <aside className="ws-bench-side" id={ids.side} aria-label="Details">
            {isBeside ? null : <Handle sheet={sheet} onSheet={setSheet} onClose={close} onDrag={setDragged} />}
            <div className="ws-bench-tabs">
              <Segments name="Beside the records" value={tab} options={TABS.map(([value, label]) => ({ value, label }))} onChange={show} />
              <IconButton tool="close" name="Close the details" onPress={close} />
            </div>
            {/* The legend has nothing to press, and a summary may have nothing: the keys scroll them all the same. */}
            <div className="ws-bench-body" tabIndex={tab === 'details' ? undefined : 0}>{beside[tab]()}</div>
          </aside>
        </>
      ) : null}
    </section>
  );
}

/* ---- Where the focus goes on ---- */

/*
 * What had the focus may go with what it stood in, when an answer comes or is taken away. The focus then goes on at the
 * page's heading where it was there, or at the name of the record chosen, or of what is asked about: never at the top.
 */
function useFocusGoesOn(): void {
  const last = useRef<Element | null>(null);
  useEffect(() => {
    const seen = ({ target }: { readonly target: EventTarget | null }): void => { last.current = target instanceof Element && target.closest('.ws-bench') ? target : null; };
    seen({ target: document.activeElement });
    document.addEventListener('focusin', seen);
    return () => document.removeEventListener('focusin', seen);
  }, []);
  useEffect(() => {
    const gone = last.current;
    if (!gone || gone.isConnected || document.activeElement !== document.body) return;
    const next = gone.matches('h1') ? ['.ws-bench h1'] : ['.ws-bench .ws-neural-title', '.ws-bench h2'];
    next.map(one => document.querySelector<HTMLElement>(one)).find(one => one !== null)?.focus({ preventScroll: true });
  });
}

/*
 * A link followed from here is remembered with this step of the browser's history, and whoever comes back to it finds the
 * focus on that link again, once what it stands in has been read. A focus the reader has moved since is left alone.
 */
export function useWayBack(isReady: boolean): (event: MouseEvent) => void {
  useFocusGoesOn();
  useEffect(() => {
    const { left, ...state } = (window.history.state ?? {}) as { readonly left?: string };
    if (!isReady || !left) return;
    window.history.replaceState(state, '');
    const here = document.activeElement;
    if (here && here !== document.body && !here.matches('h1, h2, h3')) return;
    const link = [...document.querySelectorAll<HTMLAnchorElement>('.ws-bench a[href]')].find(one => one.getAttribute('href') === left);
    link?.focus({ preventScroll: true });
    link?.scrollIntoView({ block: 'nearest' });
  }, [isReady]);
  return event => {
    const link = (event.target as Element).closest('a[href]');
    if (link && event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) window.history.replaceState({ ...window.history.state, left: link.getAttribute('href') }, '');
  };
}
