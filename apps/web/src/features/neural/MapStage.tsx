/*
 * The map of Neural's workbench: the records as cards on a ground that is moved under the stage, and the lines that join
 * them. Where a card stands and what is folded is worked out before (map-layout.ts, bench-model.ts); here it is drawn,
 * moved and pressed.
 *
 * Each card is a button. One of them is in the order of the tab key, and the arrow keys go from there to the next, so the
 * map can be walked without a pointer. What can be dragged can be done by single presses too: the tools move the map in
 * four directions, zoom it and fit it. While a hand drags, the ground is moved without drawing anything again; what
 * depends on where it stands is worked out once it rests.
 */
import { Fragment, memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent, MouseEvent, PointerEvent, ReactElement, ReactNode, RefObject } from 'react';

import type { Look } from '../assets/assets-model.ts';
import { ToneIcon } from '../assets/AssetPages.tsx';
import { CHANGE_WORDS, besideKind, changesOf, gistOf } from './bench-model.ts';
import type { BenchNode, Joined } from './bench-model.ts';
import { ChangeSign, GraveIcon, IconButton, RecordIcon, ToolIcon } from './bench-parts.tsx';
import type { Tool } from './bench-parts.tsx';
import { ZOOM, zoomAround, zoomStep } from './map-geometry.ts';
import type { CameraTarget } from './map-geometry.ts';
import { GRID, arrowHead, beyond, boxOf, centred, fitAll, fitTo, heldTo, isFar, nextOf, reveal, stemLine } from './map-layout.ts';
import type { Beyond, Box, Card, Corner, Drawing, Frame, Size, Way } from './map-layout.ts';

/* Where the map stood last, so that it stands there again after the list was looked at. */
export interface Framed { readonly key: string; readonly size: Size; readonly camera: CameraTarget }
/* How a line that is lit belongs to the record chosen: it is one of its own, or of the way to it. */
export type Strong = 'own' | 'way';

export interface MapProps<N extends BenchNode> {
  readonly name: string;
  readonly drawing: Drawing<N>;
  readonly lines: readonly Joined[];
  /* The places stay for as long as this does; under another the map is framed anew. */
  readonly mapKey: string;
  readonly kept: () => Framed | null;
  readonly onKeep: (framed: Framed) => void;
  /* The cards that stand for where the question starts, and for the record chosen. */
  readonly root: string | null;
  readonly chosen: string | null;
  /* The cards that stand out, or null where all do; the lines that do; and the relation's name on the cards at their other end. */
  readonly lit: ReadonlySet<string> | null;
  readonly strong: ReadonlyMap<string, Strong>;
  readonly tabs: ReadonlyMap<string, string>;
  /* How many records of each card a search matched. */
  readonly matches: ReadonlyMap<string, number> | null;
  readonly isTouched: boolean;
  readonly onPress: (id: string) => void;
  readonly onTurn: (key: string) => void;
  readonly onLeave: () => void;
}

const HALF = 0.5;
const ZOOM_STEP = 1.25;
const WHEEL_STEP = 1.1;
/* A line of a wheel that counts in lines, in pixels, and how long a wheel is still before the map rests. */
const WHEEL_LINE = 16;
const WHEEL_REST_MS = 140;
/* A press that moves less than this is a press on what is under it, not a drag. */
const DRAG_SLOP = 4;
/* How much of the stage one press of a direction moves the map by. */
const PAN_PART = 0.6;
/* The stage has room for the small map of all of it from this width on. */
const MINI_FROM = 600;
const PERCENT = 100;

interface Point { readonly x: number; readonly y: number }
const between = (a: Point, b: Point): Point => ({ x: (a.x + b.x) * HALF, y: (a.y + b.y) * HALF });
const apart = (a: Point, b: Point): number => Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));
const plural = (count: number, one: string): string => `${count} ${count === 1 ? one : `${one}s`}`;
/* What is under a pointer, or has the focus: a record, a folded group, or the name of an open one. */
const SPOT = '[data-spot]';
const spotOf = (target: EventTarget | null): string | null => (target instanceof Element ? target.closest(SPOT)?.getAttribute('data-spot') ?? null : null);

/* ---- Cards ---- */

/* How a thing stands, as a sign: the shape of its severity where it is told by that, or else a glyph. */
const Sign = ({ look: { severity, glyph } }: { readonly look: Look }): ReactElement => (severity ? <GraveIcon grave={severity} /> : <ToneIcon glyph={glyph} />);
/* A path or a name of one word goes on to the next line after one of its marks, and not in the middle of a number: "src/a.ts:18" has the parts "src/", "a.", "ts:" and "18", and "" has none.
   https://regex101.com/?flavor=javascript&flags=g&regex=%5B%5E%2F%3A._-%5D%2B%5B%2F%3A._-%5D*%7C%5B%2F%3A._-%5D%2B&testString=src%2Fa.ts%3A18 */
const PARTS = /[^/:._-]+[/:._-]*|[/:._-]+/g;
const broken = (label: string): ReactNode => (label.includes(' ') ? label : (label.match(PARTS) ?? []).map((part, at) => <Fragment key={`${at} ${part}`}>{at ? <wbr /> : null}{part}</Fragment>));

interface CardProps<N> { readonly card: Card<N>; readonly isChosen: boolean; readonly isDim: boolean; readonly isStop: boolean; readonly tab: string | undefined; readonly matched: number }
const cardName = (node: BenchNode, tab: string | undefined): string => [`${node.word}: ${node.label}`, node.status, node.detail, tab].filter(Boolean).join(', ');
const RecordCard = memo(({ card: { key, x, y, node }, isChosen, isDim, isStop, tab, matched }: CardProps<BenchNode>): ReactElement | null => {
  if (!node) return null;
  const grave = besideKind(node);
  return (
    <button type="button" className="ws-map-card" style={{ left: x, top: y }} data-spot={key} data-node={key} data-tone={node.look.tone} data-change={node.change} data-over={node.isOver || undefined}
      data-dim={isDim || undefined} data-match={matched > 0 || undefined} aria-pressed={isChosen} aria-label={cardName(node, tab)} tabIndex={isStop ? 0 : -1}>
      <span className="ws-map-kind"><RecordIcon icon={node.icon} />{grave ? <GraveIcon grave={grave} /> : null}</span>
      <span className="ws-map-words">
        <span className="ws-map-name">{broken(node.label)}</span>
        <span className="ws-map-state" data-sure={node.isConclusion || undefined}>{node.change ? <ChangeSign change={node.change} /> : null}{node.status && !(node.change && !node.look.severity) ? <Sign look={node.look} /> : null}<span>{node.mark || node.status || node.word}</span></span>
      </span>
      {tab ? <span className="ws-map-tab">{tab}</span> : null}
    </button>
  );
});
RecordCard.displayName = 'RecordCard';

/* What is folded, as one card: its name, how many records it holds, the gravest that may be said of one of them and how much is not known. */
const FoldedCard = memo(({ card: { key, x, y, group, held }, isChosen, isDim, isStop, tab, matched, isOpen }: CardProps<BenchNode> & { readonly isOpen: boolean }): ReactElement | null => {
  if (!group) return null;
  const gist = gistOf(held), changes = changesOf(held), name = group.label(held.length), unknown = group.unknown ? `${group.unknown} not known` : '';
  const changed = changes.map(([change, count]) => `${count} ${CHANGE_WORDS[change][0].toLowerCase()}`).join(', ');
  const said = [group.isHeap ? '' : plural(held.length, 'record'), changed || gist?.said, unknown, tab].filter(Boolean).join(', ');
  return (
    <button type="button" className="ws-map-card ws-map-folded" style={{ left: x, top: y }} data-spot={key} data-group={key} data-tone={gist?.look.tone} data-dim={isDim || undefined} data-match={matched > 0 || undefined}
      data-holds={isChosen || undefined} aria-expanded={isOpen} aria-label={[name, said].filter(Boolean).join(': ')} tabIndex={isStop ? 0 : -1}>
      <span className="ws-map-kind"><RecordIcon icon={group.icon} />{gist?.severity && !gist.look.severity ? <GraveIcon grave={gist.severity} /> : null}</span>
      <span className="ws-map-words">
        <span className="ws-map-name">{broken(name)}</span>
        <span className="ws-map-state">
          {changed ? <span>{changed}</span> : null}
          {!changed && gist ? <><Sign look={gist.look} /><span>{gist.said}</span></> : null}
          {unknown ? <span className="ws-map-unknown">{unknown}</span> : null}
        </span>
      </span>
      <span className="ws-map-more">{group.isHeap ? null : <b>{held.length}</b>}<ToolIcon tool={isOpen ? 'fold' : 'open'} /></span>
      {tab ? <span className="ws-map-tab">{tab}</span> : null}
    </button>
  );
});
FoldedCard.displayName = 'FoldedCard';

/* An open group: its name, which folds it again, over an edge around its records. */
const OpenFrame = memo(({ frame: { key, x, y, width, height, group, held }, isDim, isStop }: { readonly frame: Frame<BenchNode>; readonly isDim: boolean; readonly isStop: boolean }): ReactElement => (
  <div className="ws-map-frame" style={{ left: x, top: y, width, height }} data-dim={isDim || undefined}>
    <button type="button" className="ws-map-fold" data-spot={key} data-fold={key} aria-expanded="true" tabIndex={isStop ? 0 : -1}>
      <RecordIcon icon={group.icon} /><b>{group.label(held.length)}</b><span>{plural(held.length, 'record')}{group.unknown ? `, ${group.unknown} not known` : ''}</span><ToolIcon tool="fold" />
    </button>
  </div>
));
OpenFrame.displayName = 'OpenFrame';

/* ---- Lines ---- */

type Ends = ReadonlyMap<string, Corner>;
/* All lines of one kind are one path: where many run in one they are drawn once, and the ground stays light to move. */
const BASES = Object.freeze(['observed', 'verified', 'inferred'] as const);
function Lines({ lines, ends, strong, about }: { readonly lines: readonly Joined[]; readonly ends: Ends; readonly strong: ReadonlyMap<string, Strong>; readonly about: string | null }): ReactElement {
  const quiet = useMemo(() => {
    const drawn = lines.flatMap(({ source, target, basis }) => { const [from, to] = [ends.get(source), ends.get(target)]; return from && to ? [{ basis, isLong: isFar(from, to), d: stemLine(from, to), head: arrowHead(from, to) }] : []; });
    return BASES.flatMap(basis => [false, true].map(isLong => { const own = drawn.filter(one => one.basis === basis && one.isLong === isLong); return { basis, isLong, count: own.length, d: own.map(one => one.d).join(''), heads: own.map(one => one.head).join('') }; })).filter(one => one.count);
  }, [lines, ends]);
  const loud = lines.flatMap(line => {
    const how = strong.get(line.key) ?? (about !== null && (line.source === about || line.target === about) ? 'near' : null), [from, to] = [ends.get(line.source), ends.get(line.target)];
    return how && from && to ? [{ ...line, how, d: stemLine(from, to), head: arrowHead(from, to) }] : [];
  });
  return (
    <>
      {quiet.map(({ basis, isLong, count, d, heads }) => (
        <g key={`${basis}${String(isLong)}`} className="ws-neural-edge" data-basis={basis} data-count={count} data-long={isLong || undefined}><path className="ws-neural-line" d={d} /><path d={heads} /></g>
      ))}
      {loud.map(({ key, how, basis, d, head }) => <g key={key} className="ws-neural-edge" data-basis={basis} data-lit={how}><path className="ws-neural-line" d={d} /><path d={head} /></g>)}
    </>
  );
}

/* ---- The small map of all of it ---- */

const rectsOf = (cards: readonly Corner[]): string => cards.map(({ x, y }) => `M${x} ${y}h${GRID.width}v${GRID.height}h${-GRID.width}z`).join('');
/* It has the whole map in one small box, whatever its shape; a press on it goes there. It says nothing that the tools beside it do not do. */
function SmallMap({ cards, lit, box, pane, onGo }: { readonly cards: readonly Card<BenchNode>[]; readonly lit: ReadonlySet<string> | null; readonly box: Box; readonly pane: RefObject<HTMLSpanElement | null>; readonly onGo: (at: Point) => void }): ReactElement {
  const all = useMemo(() => rectsOf(cards), [cards]), some = useMemo(() => (lit ? rectsOf(cards.filter(one => lit.has(one.key))) : ''), [cards, lit]);
  const [width, height] = [box.maxX - box.minX, box.maxY - box.minY];
  const go = (event: PointerEvent<HTMLDivElement>): void => {
    if (event.type === 'pointermove' && !event.currentTarget.hasPointerCapture(event.pointerId)) return;
    event.currentTarget.setPointerCapture(event.pointerId);
    const rect = event.currentTarget.getBoundingClientRect();
    onGo({ x: box.minX + (event.clientX - rect.left) / rect.width * width, y: box.minY + (event.clientY - rect.top) / rect.height * height });
  };
  return (
    <div className="ws-map-mini" aria-hidden="true" onPointerDown={go} onPointerMove={go}>
      <svg viewBox={`${box.minX} ${box.minY} ${width} ${height}`} preserveAspectRatio="none" focusable="false"><path d={all} />{some ? <path className="ws-map-mini-lit" d={some} /> : null}</svg>
      <span className="ws-map-pane" ref={pane} />
    </div>
  );
}

/* ---- The stage ---- */

const TOOLS = Object.freeze([['back', 'Move left', -1, 0], ['up', 'Move up', 0, -1], ['down', 'Move down', 0, 1], ['forward', 'Move right', 1, 0]] as const satisfies readonly (readonly [Tool, string, number, number])[]);
const ARROWS: Readonly<Partial<Record<string, Way>>> = Object.freeze({ ArrowLeft: 'left', ArrowRight: 'right', ArrowUp: 'up', ArrowDown: 'down' });
const PANS: Readonly<Record<Way, readonly [number, number]>> = Object.freeze({ left: [-1, 0], right: [1, 0], up: [0, -1], down: [0, 1] });
const NOWHERE: Beyond = Object.freeze({ left: 0, right: 0, up: false, down: false });
const START: CameraTarget = Object.freeze({ zoom: 1, panX: 0, panY: 0 });
/* Where the page itself scrolls, its wheel is its own; the map then takes it with Ctrl or Command alone. */
const pageScrolls = (): boolean => document.documentElement.scrollHeight > document.documentElement.clientHeight + 1;
/* A name of the columns at the head of the stage; its words follow the column under it. */
const headStyle = ({ zoom, panX }: CameraTarget, { width }: Size, x: number): readonly [transform: string, width: string] => [`translateX(${width * HALF + panX + x * zoom}px)`, `${GRID.width * zoom}px`];

export function MapStage<N extends BenchNode>({ name, drawing, lines, mapKey, kept, onKeep, root, chosen, lit, strong, tabs, matches, isTouched, onPress, onTurn, onLeave }: MapProps<N>): ReactElement {
  const ground = useRef<HTMLDivElement>(null), world = useRef<HTMLDivElement>(null), strip = useRef<HTMLDivElement>(null), pane = useRef<HTMLSpanElement>(null);
  const [size, setSize] = useState<Size | null>(null);
  /* Where the ground stands now, and where it rested last: only the second draws anything again. */
  const camera = useRef<CameraTarget>(START);
  const [rested, setRested] = useState<CameraTarget>(START);
  const [isDragging, setDragging] = useState(false);
  /* What a pointer rests on or the keyboard is at, and the card that the tab key comes to. */
  const [about, setAbout] = useState<string | null>(null);
  const [stop, setStop] = useState<string | null>(null);
  const { cards, frames, heads, left, box } = drawing;
  const at = useMemo(() => new Map(cards.map(one => [one.key, one])), [cards]);
  const spots = useMemo(() => [...cards, ...frames.map(({ key, x, y }) => ({ key, x, y }))], [cards, frames]);

  const paint = useCallback((): void => {
    if (!size || !world.current) return;
    const now = camera.current, { zoom, panX, panY } = now, [x, y] = [size.width * HALF + panX, size.height * HALF + panY];
    world.current.style.transform = `translate3d(${x}px,${y}px,0) scale(${zoom})`;
    [...strip.current?.children ?? []].forEach((head, nth) => {
      const [transform, width] = headStyle(now, size, heads[nth]?.x ?? 0);
      Object.assign((head as HTMLElement).style, { transform, width } satisfies CSSProperties);
    });
    if (!pane.current) return;
    const [wide, high] = [(box.maxX - box.minX) * zoom, (box.maxY - box.minY) * zoom], part = (length: number, whole: number): string => `${length / whole * PERCENT}%`;
    Object.assign(pane.current.style, { left: part(-x - box.minX * zoom, wide), top: part(-y - box.minY * zoom, high), width: part(size.width, wide), height: part(size.height, high) } satisfies CSSProperties);
  }, [size, heads, box]);
  const rest = useCallback((): void => {
    if (size) onKeep({ key: mapKey, size, camera: camera.current });
    setRested(camera.current);
  }, [size, mapKey, onKeep]);
  const move = useCallback((next: CameraTarget, isRest = true): void => {
    if (!size) return;
    camera.current = heldTo(next, size, box);
    paint();
    if (isRest) rest();
  }, [size, box, paint, rest]);

  useLayoutEffect(() => {
    const element = ground.current;
    if (!element) return undefined;
    const measure = (): void => setSize(now => (now?.width === element.clientWidth && now.height === element.clientHeight ? now : { width: element.clientWidth, height: element.clientHeight }));
    measure();
    const watch = new ResizeObserver(measure);
    watch.observe(element);
    return () => watch.disconnect();
  }, []);
  /* What is drawn anew is put where the ground stands before it is seen. */
  useLayoutEffect(paint);
  /*
   * Framed for a new map; held at its top left when the stage takes another size, as it does when the details open beside
   * it; and moved to a record that is chosen out of sight, or that a repository read since then has put out of sight. What
   * is laid out anew under the same key moves nothing else.
   */
  const card = chosen === null ? undefined : at.get(chosen);
  useLayoutEffect(() => {
    if (!size) return;
    const last = kept(), before = last?.key === mapKey ? last : null;
    const held = before ? { ...before.camera, panX: before.camera.panX + (before.size.width - size.width) * HALF, panY: before.camera.panY + (before.size.height - size.height) * HALF }
      : fitTo(size, box, boxOf([root, chosen].flatMap(key => at.get(key ?? '') ?? [])));
    camera.current = card ? reveal(held, size, boxOf([card])) : held;
    paint();
    rest();
  }, [mapKey, size, chosen, card?.x, card?.y]);

  /* ---- A pointer, two fingers, the wheel ---- */
  const pointers = useRef(new Map<number, Point>()), moved = useRef(false);
  const zoomTo = useCallback((point: Point, factor: number, isRest: boolean): void => {
    const rect = ground.current?.getBoundingClientRect();
    if (rect && size) move(zoomAround({ ...size, ...camera.current }, point.x - rect.left, point.y - rect.top, camera.current.zoom * factor), isRest);
  }, [size, move]);
  useEffect(() => {
    const element = ground.current;
    if (!element) return undefined;
    let timer = 0;
    const wheel = (event: WheelEvent): void => {
      const isZoom = event.ctrlKey || event.metaKey;
      if (!isZoom && pageScrolls()) return;
      event.preventDefault();
      const length = event.deltaMode === WheelEvent.DOM_DELTA_PIXEL ? 1 : WHEEL_LINE, [dx, dy] = event.shiftKey && !event.deltaX ? [event.deltaY, 0] : [event.deltaX, event.deltaY];
      if (isZoom) zoomTo({ x: event.clientX, y: event.clientY }, event.deltaY < 0 ? WHEEL_STEP : 1 / WHEEL_STEP, false);
      else move({ ...camera.current, panX: camera.current.panX - dx * length, panY: camera.current.panY - dy * length }, false);
      element.setAttribute('data-dragging', 'true');
      window.clearTimeout(timer);
      timer = window.setTimeout(() => { element.removeAttribute('data-dragging'); rest(); }, WHEEL_REST_MS);
    };
    element.addEventListener('wheel', wheel, { passive: false });
    return () => { element.removeEventListener('wheel', wheel); window.clearTimeout(timer); };
  }, [zoomTo, move, rest]);
  const down = (event: PointerEvent): void => {
    if (!pointers.current.size) moved.current = false;
    pointers.current.set(event.pointerId, { x: event.clientX, y: event.clientY });
  };
  const drag = (event: PointerEvent<HTMLDivElement>): void => {
    const from = pointers.current.get(event.pointerId), to = { x: event.clientX, y: event.clientY };
    if (!from) { if (event.pointerType === 'mouse') setAbout(spotOf(event.target)); return; }
    if (!moved.current && pointers.current.size === 1 && Math.hypot(to.x - from.x, to.y - from.y) < DRAG_SLOP) return;
    if (!moved.current) { moved.current = true; setAbout(null); setDragging(true); }
    if (!event.currentTarget.hasPointerCapture(event.pointerId)) event.currentTarget.setPointerCapture(event.pointerId);
    const other = [...pointers.current].find(([id]) => id !== event.pointerId)?.[1];
    pointers.current.set(event.pointerId, to);
    const [before, after] = other ? [between(from, other), between(to, other)] : [from, to];
    if (other) zoomTo(after, apart(to, other) / apart(from, other), false);
    move({ ...camera.current, panX: camera.current.panX + after.x - before.x, panY: camera.current.panY + after.y - before.y }, false);
  };
  const up = (event: PointerEvent): void => {
    pointers.current.delete(event.pointerId);
    if (pointers.current.size || !moved.current) return;
    setDragging(false);
    rest();
  };
  /* A press that dragged the ground chose nothing; one on the ground itself lets go of what is chosen. */
  const press = (event: MouseEvent): void => {
    if (moved.current) { moved.current = false; return; }
    const target = event.target instanceof Element ? event.target.closest(SPOT) : null, key = target?.getAttribute('data-spot');
    if (!target || !key) { if (chosen !== null) onLeave(); return; }
    setStop(key);
    if (target.hasAttribute('data-node')) onPress(key); else onTurn(key);
  };

  /* ---- The keyboard ---- */
  const own = [stop, chosen, root].find(key => key !== null && spots.some(one => one.key === key)) ?? spots[0]?.key ?? null;
  const focusOn = (key: string): void => ground.current?.querySelector<HTMLElement>(`[data-spot="${CSS.escape(key)}"]`)?.focus({ preventScroll: true });
  const pan = ([x, y]: readonly [number, number]): void => { if (size) move({ ...camera.current, panX: camera.current.panX - x * size.width * PAN_PART, panY: camera.current.panY - y * size.height * PAN_PART }); };
  const zoomBy = (factor: number): void => move(zoomStep(camera.current, factor));
  const showAll = (): void => { if (size) move(fitAll(size, box)); };
  const keys = (event: KeyboardEvent): void => {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    const way = ARROWS[event.key], zoom = ({ '+': ZOOM_STEP, '=': ZOOM_STEP, '-': 1 / ZOOM_STEP } as Partial<Record<string, number>>)[event.key];
    if (way && event.shiftKey) pan(PANS[way]);
    else if (way) { const from = spots.find(one => one.key === (spotOf(event.target) ?? own)), next = from && nextOf(from, spots, way); if (next) focusOn(next.key); }
    else if (zoom) zoomBy(zoom);
    else if (event.key === '0') showAll();
    else return;
    event.preventDefault();
  };
  const focused = (event: { readonly target: EventTarget }): void => {
    const key = spotOf(event.target), spot = spots.find(one => one.key === key);
    if (!spot || !size || !(event.target as Element).matches(':focus-visible')) return;
    setStop(spot.key);
    setAbout(spot.key);
    move(reveal(camera.current, size, boxOf([spot])));
  };

  const past = size ? beyond(rested, size, heads, box) : NOWHERE;
  const isMini = size !== null && size.width >= MINI_FROM && (past.left + past.right > 0 || past.up || past.down);
  const chosenBox = chosen !== null && at.has(chosen) ? boxOf(cards.filter(one => one.key === chosen || strong.size > 0 && lit?.has(one.key))) : null;
  const isDim = (key: string): boolean => (lit !== null && !lit.has(key)) || (matches !== null && !matches.has(key));
  return (
    <div className="ws-map" data-left={past.left > 0 || undefined} data-right={past.right > 0 || undefined} data-up={past.up || undefined} data-down={past.down || undefined}>
      <div className="ws-neural-stage" ref={ground} role="group" aria-label={`${name}: the map. The arrow keys go from record to record, and plus and minus zoom.`} data-dragging={isDragging || undefined} data-lit={lit !== null || undefined}
        onPointerDown={down} onPointerMove={drag} onPointerUp={up} onPointerCancel={up} onPointerLeave={() => setAbout(null)} onClick={press} onKeyDown={keys} onFocus={focused} onBlur={() => setAbout(null)}
        onScroll={event => { event.currentTarget.scrollTo(0, 0); }}>
        <div className="ws-map-world" ref={world} style={{ width: box.maxX, height: box.maxY }}>
          {frames.map(frame => <OpenFrame key={frame.key} frame={frame} isStop={frame.key === own} isDim={lit !== null && !frame.held.some(one => lit.has(one.id))} />)}
          <svg className="ws-neural-svg" width={box.maxX} height={box.maxY} aria-hidden="true" focusable="false"><Lines lines={lines} ends={at} strong={strong} about={about} /></svg>
          {cards.map(card => {
            const shared = { card, isChosen: card.key === chosen, isDim: isDim(card.key), isStop: card.key === own, tab: tabs.get(card.key), matched: matches?.get(card.key) ?? 0 };
            return card.node ? <RecordCard key={card.key} {...shared} /> : <FoldedCard key={card.key} {...shared} isOpen={card.held.some(one => at.has(one.id))} />;
          })}
        </div>
      </div>
      <div className="ws-map-heads" ref={strip} aria-hidden="true">
        {heads.map(({ label, kinds, count }) => { const more = kinds.reduce((sum, kind) => sum + (left.get(kind) ?? 0), 0); return <span key={label} className="ws-map-head"><b>{label}</b> {count}{more ? <em> · {more} only in the list</em> : null}</span>; })}
      </div>
      {past.left ? <button type="button" className="ws-map-past" data-side="left" onClick={() => pan(PANS.left)}><ToolIcon tool="back" />{past.left}<span> more {past.left === 1 ? 'column' : 'columns'}</span></button> : null}
      {past.right ? <button type="button" className="ws-map-past" data-side="right" onClick={() => pan(PANS.right)}>{past.right}<span> more {past.right === 1 ? 'column' : 'columns'}</span><ToolIcon tool="forward" /></button> : null}
      {isMini ? <SmallMap cards={cards} lit={lit} box={box} pane={pane} onGo={to => { if (size) move(centred(size, box, camera.current.zoom, to)); }} /> : null}
      <Hint about={cards.find(one => one.key === about) ?? null} frame={frames.find(one => one.key === about) ?? null} isChosen={about !== null && about === chosen} isTouched={isTouched} />
      <div className="ws-map-tools" role="group" aria-label="Move and zoom the map">
        {TOOLS.map(([tool, words, x, y]) => <IconButton key={tool} tool={tool} name={words} onPress={() => pan([x, y])} />)}
        <IconButton tool="further" name="Zoom out" isOff={rested.zoom <= ZOOM.min} onPress={() => zoomBy(1 / ZOOM_STEP)} />
        <IconButton tool="closer" name="Zoom in" isOff={rested.zoom >= ZOOM.max} onPress={() => zoomBy(ZOOM_STEP)} />
        <IconButton tool="all" name="Fit all of it" onPress={showAll} />
        <IconButton tool="chosen" name="Fit the record chosen" isOff={chosenBox === null} onPress={() => { if (size && chosenBox) move(fitTo(size, chosenBox, chosenBox)); }} />
      </div>
    </div>
  );
}

/* What a press on the thing under the pointer, or at the keyboard's place, will do, with its whole name; and until anything was pressed, what there is to press. */
const FINGERS = '(pointer: coarse)';
function Hint({ about, frame, isChosen, isTouched }: { readonly about: Card<BenchNode> | null; readonly frame: Frame<BenchNode> | null; readonly isChosen: boolean; readonly isTouched: boolean }): ReactElement | null {
  const isTouch = window.matchMedia(FINGERS).matches;
  const press = isTouch ? 'Tap' : 'Press';
  if (about?.node) return <p className="ws-map-hint" aria-hidden="true"><b>{about.node.label}</b><span>{isChosen ? `${press} to go to its details` : `${press} to light its way and see its evidence`}</span></p>;
  if (about?.group) return <p className="ws-map-hint" aria-hidden="true"><b>{about.group.label(about.held.length)}</b><span>{press} to open or fold {plural(about.held.length, 'record')} here</span></p>;
  if (frame) return <p className="ws-map-hint" aria-hidden="true"><b>{frame.group.label(frame.held.length)}</b><span>{press} to fold it into one card</span></p>;
  return isTouched ? null : <p className="ws-map-hint" aria-hidden="true"><b>{press} a record</b><span>to light its way and see its evidence{isTouch ? '' : '. Drag to move'}</span></p>;
}
