/*
 * Where each thing stands on Neural's map: the place that a record is given, what is drawn of what is folded, the lines
 * from one card to another, and where the camera goes to show some of it. No DOM here.
 *
 * Every card stands on one grid of rows and columns, whatever group it is of, so that a line has a gap to go along
 * between any two rows and never passes behind a card that it does not join. A group owns a run of rows. A record keeps
 * the place that it was given while newer answers come, and what is over leaves its place empty.
 */
import { isFolded } from './bench-model.ts';
import type { BenchNode, Column, Folds, Group, Groups } from './bench-model.ts';
import { FIT_MAX, ZOOM, clamp } from './map-geometry.ts';
import type { CameraTarget } from './map-geometry.ts';

const HALF = 0.5;
const half = (length: number): number => length * HALF;

/* How large a card is drawn, and the room between two columns and between two rows. */
export interface Grid { readonly width: number; readonly height: number; readonly columnGap: number; readonly rowGap: number }
const CARD_W = 200;
const CARD_H = 68;
const COLUMN_GAP = 52;
const ROW_GAP = 16;
export const GRID: Grid = Object.freeze({ width: CARD_W, height: CARD_H, columnGap: COLUMN_GAP, rowGap: ROW_GAP });
const ACROSS = CARD_W + COLUMN_GAP;
const DOWN = CARD_H + ROW_GAP;

/* The most cards that one lane of one group draws, and all of the map: the list holds every record. */
export const MAP_ROWS = 40;
export const MAP_CARDS = 480;

/* ---- The place each is given ---- */

interface Spot { readonly group: string; readonly kind: string; readonly column: number; readonly row: number }
export interface Places {
  /* The group, the column and the row in it of each record that stands by itself, and of each heap. */
  readonly spots: ReadonlyMap<string, Spot>;
  readonly heaps: ReadonlyMap<string, readonly string[]>;
  /* The first free row of each column of a group. */
  readonly feet: ReadonlyMap<string, number>;
  readonly order: readonly string[];
  /* The columns in which one record begins at the row of another: what makes room in one of them makes it in all. */
  readonly tied: ReadonlySet<number>;
}
export const NO_PLACES: Places = Object.freeze({ spots: new Map(), heaps: new Map(), feet: new Map(), order: Object.freeze([]), tied: new Set<number>() });
/* What is of no group. */
const NONE = '';

const columnsBy = (columns: readonly Column[]): ReadonlyMap<string, number> => new Map(columns.flatMap(({ kinds }, at) => kinds.map(kind => [kind, at] as const)));

/*
 * The places of these records, those given out before kept as they are. They are given lane by lane, each record the
 * first free row at the foot of its column in its group; what `beside` names a record for stands from the row of that
 * record on, and that one where there is room for it, so that a result and its answers are level. A heap has one place.
 */
export function placesOf(nodes: readonly Pick<BenchNode, 'id' | 'kind'>[], columns: readonly Column[], groups: Groups, beside: (id: string) => string | null, before: Places = NO_PLACES): Places {
  const columnOf = columnsBy(columns), spots = new Map(before.spots), feet = new Map(before.feet), tied = new Set(before.tied);
  const heaps = new Map([...before.heaps].map(([key, ids]): [string, string[]] => [key, [...ids]])), held = new Set([...before.heaps.values()].flat());
  const order = [...before.order, ...groups.order.filter(key => !before.order.includes(key))];
  const followers = new Map<string, typeof nodes[number][]>(), lanes = new Map<string, typeof nodes[number][]>(), here = new Set(nodes.map(node => node.id));
  nodes.forEach(node => {
    const named = beside(node.id), first = named !== null && here.has(named) ? named : null, list = first === null ? lanes : followers, key = first ?? node.kind, own = list.get(key);
    if (own) own.push(node); else list.set(key, [node]);
  });
  const footOf = (group: string, column: number): number => feet.get(`${group} ${column}`) ?? 0;
  const give = (node: typeof nodes[number], from: number): void => {
    const column = columnOf.get(node.kind);
    if (column === undefined || spots.has(node.id) || held.has(node.id)) return;
    const group = groups.groupOf.get(node.id) ?? NONE, heap = groups.heapOf.get(node.id), mates = heap === undefined ? undefined : heaps.get(heap);
    if (heap !== undefined) held.add(node.id);
    if (mates) { mates.push(node.id); return; }
    if (heap !== undefined) heaps.set(heap, [node.id]);
    const row = Math.max(footOf(group, column), from);
    spots.set(heap ?? node.id, { group, kind: node.kind, column, row });
    feet.set(`${group} ${column}`, row + 1);
  };
  const place = (node: typeof nodes[number]): void => {
    const own = followers.get(node.id) ?? [], other = own[0] === undefined ? undefined : columnOf.get(own[0].kind), group = groups.groupOf.get(node.id) ?? NONE;
    const column = columnOf.get(node.kind), stands = !groups.heapOf.has(node.id);
    if (stands && other !== undefined && column !== undefined) { tied.add(column); tied.add(other); }
    give(node, stands && other !== undefined ? footOf(group, other) : 0);
    own.forEach(one => give(one, spots.get(node.id)?.row ?? 0));
  };
  columns.forEach(({ kinds }) => kinds.forEach(kind => lanes.get(kind)?.forEach(place)));
  return { spots, heaps, feet, order, tied };
}

/* ---- What is drawn ---- */

export interface Corner { readonly x: number; readonly y: number }
export interface Box { readonly minX: number; readonly minY: number; readonly maxX: number; readonly maxY: number }
/* A card: a record, or what is folded into one, with the records of it that are there. */
export interface Card<N> extends Corner { readonly key: string; readonly kind: string; readonly node: N | null; readonly group: Group | null; readonly held: readonly N[] }
/* An open group: its name above its records, and an edge around them. */
export interface Frame<N> extends Corner { readonly key: string; readonly width: number; readonly height: number; readonly group: Group; readonly held: readonly N[] }
export interface Head extends Column { readonly x: number; readonly count: number }
export interface Drawing<N> {
  readonly cards: readonly Card<N>[];
  readonly frames: readonly Frame<N>[];
  /* The columns that are used, with how many records each holds. */
  readonly heads: readonly Head[];
  /* By lane, how many records of an open group are not drawn, because so many of them are. */
  readonly left: ReadonlyMap<string, number>;
  readonly box: Box;
}

/* A frame's name stands in the row before its records; its edge stands off them, and off the row after. */
const NAME_ROOM = 38;
const FRAME_PAD = 12;
const FRAME_FOOT = 7;

/* A row that a lane has been given, with the card that stands in it; none where its record is not there at this moment. */
interface Row<N> { readonly column: number; readonly row: number; readonly kind: string; readonly card: Omit<Card<N>, 'x' | 'y'> | null }
/* The records of an open group, row by row: a heap that is open has its records under its card, and what stands lower in its column, or in one tied to it, goes down by as many rows. */
function rowsOf<N extends BenchNode>(spots: readonly (readonly [string, Spot])[], { heaps, tied }: Places, groups: Groups, folds: Folds, byId: ReadonlyMap<string, N>): readonly Row<N>[] {
  const isOpen = (key: string): boolean => { const heap = groups.all.get(key); return heap !== undefined && !isFolded(heap, folds); };
  const open = spots.filter(([key]) => heaps.has(key) && isOpen(key)).map(([key, spot]) => ({ ...spot, size: heaps.get(key)?.length ?? 0 }));
  const isBound = (a: number, b: number): boolean => a === b || (tied.has(a) && tied.has(b));
  const rowOf = ({ column, row }: Spot): number => {
    const above = new Map<number, number>();
    open.filter(one => one.row < row && isBound(one.column, column)).forEach(one => above.set(one.row, Math.max(above.get(one.row) ?? 0, one.size)));
    return row + [...above.values()].reduce((sum, size) => sum + size, 0);
  };
  return spots.flatMap(([key, spot]): readonly Row<N>[] => {
    const ids = heaps.get(key), row = rowOf(spot), { column, kind } = spot;
    const own = (id: string, at: number): Row<N> => { const node = byId.get(id); return { column, row: at, kind, card: node ? { key: id, kind, node, group: null, held: [] } : null }; };
    if (!ids) return [own(key, row)];
    const group = groups.all.get(key), those = ids.flatMap(id => byId.get(id) ?? []);
    if (!group) return ids.map((id, nth) => own(id, row + nth));
    return [{ column, row, kind, card: those.length ? { key, kind, node: null, group, held: those } : null }, ...(isOpen(key) ? ids.map((id, nth) => own(id, row + 1 + nth)) : [])];
  });
}
/* The first so many rows of each lane, and how many of its records are left out: of what is folded, all that it holds. */
function cut<N extends { readonly id: string }>(rows: readonly Row<N>[], left: Map<string, number>, room: number): readonly Row<N>[] {
  const drawn = new Map<string, number>(), own = new Set(rows.map(({ card }) => card?.key));
  const countOf = (card: Row<N>['card']): number => (card?.node ? 1 : (card?.held ?? []).filter(one => !own.has(one.id)).length);
  let free = room;
  return [...rows].sort((a, b) => a.row - b.row).filter(({ kind, card }) => {
    const count = drawn.get(kind) ?? 0;
    if (count >= MAP_ROWS || free <= 0) { left.set(kind, (left.get(kind) ?? 0) + countOf(card)); return false; }
    drawn.set(kind, count + 1);
    free -= 1;
    return true;
  });
}

/*
 * What the map shows of these records where some of their groups are folded. What is of no group stands beside the
 * others where they leave its columns to it, and before them where they do not. A column that nothing stands in is not
 * there; one whose records are only not there at this moment is, so that nothing moves from one moment to the next.
 */
export function drawingOf<N extends BenchNode>(nodes: readonly N[], columns: readonly Column[], groups: Groups, folds: Folds, places: Places): Drawing<N> {
  const byId = new Map(nodes.map(one => [one.id, one])), columnOf = columnsBy(columns);
  const members = new Map<string, N[]>(), spots = new Map<string, (readonly [string, Spot])[]>(), left = new Map<string, number>();
  nodes.forEach(one => { const key = groups.groupOf.get(one.id) ?? NONE, own = members.get(key); if (own) own.push(one); else members.set(key, [one]); });
  places.spots.forEach((spot, key) => { const own = spots.get(spot.group); if (own) own.push([key, spot]); else spots.set(spot.group, [[key, spot]]); });
  const isShut = (key: string): boolean => { const group = groups.all.get(key); return group !== undefined && isFolded(group, folds); };
  /* The columns of a group, whether or not anything is in them at this moment. */
  const usedBy = (key: string): readonly number[] => {
    const group = groups.all.get(key);
    return isShut(key) && group ? [columnOf.get(group.kind) ?? 0] : [...new Set((spots.get(key) ?? []).map(([, spot]) => spot.column))];
  };
  const shown = places.order.filter(key => spots.has(key)), others = new Set(shown.flatMap(usedBy)), own = usedBy(NONE);
  const isBeside = own.length > 0 && own.every(column => !others.has(column));
  const used = [...new Set([...others, ...own])].sort((a, b) => a - b), across = new Map(used.map((column, at) => [column, at * ACROSS]));

  const cards: Card<N>[] = [], frames: Frame<N>[] = [];
  /* The first row that is free, and how many have been given out: a record that is not there now has its own all the same. */
  let top = 0, given = 0;
  const put = (rows: readonly Row<N>[], from: number): number => {
    const kept = cut(rows, left, MAP_CARDS - given);
    given += kept.length;
    kept.forEach(({ column, row, card }) => { if (card) cards.push({ ...card, x: across.get(column) ?? 0, y: (from + row) * DOWN }); });
    return kept.reduce((most, { row }) => Math.max(most, row + 1), 0);
  };
  const open = (key: string): readonly Row<N>[] => rowsOf(spots.get(key) ?? [], places, groups, folds, byId);
  const isFirstNamed = shown[0] !== undefined && groups.all.has(shown[0]) && !isShut(shown[0]);
  const loose = own.length ? put(open(NONE), isBeside && isFirstNamed ? 1 : 0) : 0;
  if (!isBeside) top = loose;
  shown.forEach(key => {
    const group = groups.all.get(key), those = members.get(key) ?? [];
    if (group && isShut(key)) {
      if (given >= MAP_CARDS) { left.set(group.kind, (left.get(group.kind) ?? 0) + those.length); return; }
      given += 1;
      if (those.length) cards.push({ key, kind: group.kind, node: null, group, held: those, x: across.get(columnOf.get(group.kind) ?? 0) ?? 0, y: top * DOWN });
      top += 1;
      return;
    }
    const from = top + (group ? 1 : 0), height = put(open(key), from);
    if (group && those.length) {
      const at = usedBy(key).map(column => across.get(column) ?? 0), [first, last] = [Math.min(...at), Math.max(...at)];
      frames.push({ key, group, held: those, x: first - FRAME_PAD, y: from * DOWN - NAME_ROOM, width: last - first + CARD_W + FRAME_PAD + FRAME_PAD, height: NAME_ROOM + Math.max(height, 1) * DOWN - ROW_GAP + FRAME_FOOT });
    }
    top = from + Math.max(height, 1);
  });
  const heads = used.map((column, at): Head => {
    const { label, kinds } = columns[column] ?? { label: '', kinds: [] };
    return { label, kinds, x: at * ACROSS, count: nodes.filter(one => kinds.includes(one.kind)).length };
  });
  return { cards, frames, heads, left, box: boxOf(cards, frames) };
}
/* All that these take. */
export function boxOf(cards: readonly Corner[], frames: readonly (Corner & { readonly width: number; readonly height: number })[] = []): Box {
  const all = [...cards.map(one => ({ ...one, width: CARD_W, height: CARD_H })), ...frames];
  if (!all.length) return { minX: 0, minY: 0, maxX: CARD_W, maxY: CARD_H };
  return all.reduce((box, { x, y, width, height }) => ({ minX: Math.min(box.minX, x), minY: Math.min(box.minY, y), maxX: Math.max(box.maxX, x + width), maxY: Math.max(box.maxY, y + height) }),
    { minX: Infinity, minY: Infinity, maxX: -Infinity, maxY: -Infinity });
}

/* ---- Lines ---- */

/* A line from point to point, level and upright in turn, each corner rounded as far as the stretches beside it leave room. */
const ROUND = 7;
const far = (a: Corner, b: Corner): number => Math.abs(b.x - a.x) + Math.abs(b.y - a.y);
const along = (a: Corner, b: Corner, length: number): string => { const part = length / Math.max(far(a, b), 1); return `${a.x + (b.x - a.x) * part} ${a.y + (b.y - a.y) * part}`; };
const cornered = (points: readonly Corner[]): string => points.map((point, at) => {
  const [before, after] = [points[at - 1], points[at + 1]];
  if (!before || !after) return `${before ? 'L' : 'M'}${point.x} ${point.y}`;
  const round = Math.min(ROUND, half(far(before, point)), half(far(point, after)));
  return `L${along(point, before, round)}Q${point.x} ${point.y} ${along(point, after, round)}`;
}).join('');
/* One of a few places across a gap, between two shares of it, by a card's row or its column. */
const PLACES = 4;
const placeIn = (gap: number, at: number, from: number, to: number): number => Math.round(gap * (from + (to - from) * ((at % PLACES) + 1) / PLACES));
/* How far across a gap a line turns last, so that its head has a stretch to stand on, and how low in the gap between two rows it passes last. */
const LAST_TURN = 0.8;
const LAST_LEVEL = 0.8;
/*
 * The line from one card to another, each given by its top left corner: only level and upright, so that all lines of
 * one card leave on one stem and forty of them are a comb and not a fan. The stems of cards in rows beside each other,
 * and the levels of columns beside each other, stand apart: the line of one never runs on in that of another. None
 * passes behind a card that it does not join, and two of one column are joined at their right.
 */
export function stemLine(source: Corner, target: Corner, { width, height, columnGap, rowGap }: Grid = GRID): string {
  const [row, column] = [Math.round(source.y / (height + rowGap)), Math.round(source.x / (width + columnGap))];
  const [y1, y2] = [source.y + half(height), target.y + half(height)];
  const forward = target.x >= source.x, way = forward ? 1 : -1;
  const x1 = forward ? source.x + width : source.x, x2 = target.x + (target.x > source.x ? 0 : width);
  const stem = x1 + way * placeIn(columnGap, row, 0, HALF);
  if (Math.abs(x2 - x1) <= columnGap) return y1 === y2 && x1 !== x2 ? cornered([{ x: x1, y: y1 }, { x: x2, y: y2 }]) : cornered([{ x: x1, y: y1 }, { x: stem, y: y1 }, { x: stem, y: y2 }, { x: x2, y: y2 }]);
  const level = (target.y < source.y ? source.y - rowGap : source.y + height) + placeIn(rowGap, column, 0, LAST_LEVEL), turn = x2 - way * (columnGap - placeIn(columnGap, column, HALF, LAST_TURN));
  return cornered([{ x: x1, y: y1 }, { x: stem, y: y1 }, { x: stem, y: level }, { x: turn, y: level }, { x: turn, y: y2 }, { x: x2, y: y2 }]);
}
/* Whether it goes past a column, or back: such lines are quiet until they are asked for. */
export const isFar = (source: Corner, target: Corner): boolean => target.x <= source.x || target.x - source.x > ACROSS;
/* The next thing to stand on from one, by a key that points one way: across, the nearest column and in it what is most level; up or down, the nearest of the same column. */
export type Way = 'left' | 'right' | 'up' | 'down';
export function nextOf<S extends Corner>(from: Corner, spots: readonly S[], way: Way): S | null {
  const isAcross = way === 'left' || way === 'right', sign = way === 'left' || way === 'up' ? -1 : 1;
  const ahead = (one: S): number => sign * (isAcross ? one.x - from.x : one.y - from.y), aside = (one: S): number => Math.abs(isAcross ? one.y - from.y : one.x - from.x);
  const those = spots.filter(one => ahead(one) > (isAcross ? half(CARD_W) : 1) && (isAcross || aside(one) < half(CARD_W)));
  return [...those].sort((a, b) => (isAcross ? Math.round((ahead(a) - ahead(b)) / ACROSS) : ahead(a) - ahead(b)) || aside(a) - aside(b))[0] ?? null;
}
/* The head of that line, where it reaches the card that the relation is said of: a line without one would not tell "A names B" from "B names A". */
const HEAD_L = 6;
const HEAD_W = 3.5;
export function arrowHead(source: Corner, target: Corner, { width, height }: Grid = GRID): string {
  const isForward = target.x > source.x, x = target.x + (isForward ? 0 : width), y = target.y + half(height), back = x + (isForward ? -HEAD_L : HEAD_L);
  return `M${back} ${y - HEAD_W}L${x} ${y}L${back} ${y + HEAD_W}`;
}

/* ---- Where the camera goes ---- */

export interface Size { readonly width: number; readonly height: number }
/* What the names of the columns and the tools cover at the stage's edges, in pixels. */
const EDGE_ROOM = 24;
const HEADS_ROOM = 52;
const TOOLS_ROOM = 60;
export const STAGE_INSETS = Object.freeze({ left: EDGE_ROOM, right: EDGE_ROOM, top: HEADS_ROOM, bottom: TOOLS_ROOM });
/* The least that a card is drawn at unasked, where the smallest of its words stand at 11 pixels, and the most. */
const READABLE = 0.9;
const FIRST_MOST = 1.1;
const roomOf = (size: Size): Size => ({ width: Math.max(1, size.width - STAGE_INSETS.left - STAGE_INSETS.right), height: Math.max(1, size.height - STAGE_INSETS.top - STAGE_INSETS.bottom) });
const fitOf = (room: Size, box: Box): number => Math.min(room.width / Math.max(1, box.maxX - box.minX), room.height / Math.max(1, box.maxY - box.minY));

/* The camera at a zoom with this point of the map in the middle of what the tools leave free, as far as the map goes on; a side of it that has room to spare is centred. */
export function centred(size: Size, box: Box, zoom: number, at: Corner): CameraTarget {
  const room = roomOf(size);
  const along_ = (low: number, length: number, [first, last]: readonly [number, number], middle: number): number => {
    const span = (last - first) * zoom;
    return span <= length ? low + half(length - span) - first * zoom : clamp(low + half(length) - middle * zoom, low + length - last * zoom, low - first * zoom);
  };
  return {
    zoom, panX: along_(STAGE_INSETS.left, room.width, [box.minX, box.maxX], at.x) - half(size.width), panY: along_(STAGE_INSETS.top, room.height, [box.minY, box.maxY], at.y) - half(size.height)
  };
}
/* Where the camera goes to show all of the map, however small that makes it: it is asked for by name, so no least zoom holds it back. */
export const fitAll = (size: Size, box: Box): CameraTarget => centred(size, box, Math.min(fitOf(roomOf(size), box), FIT_MAX), { x: half(box.minX + box.maxX), y: half(box.minY + box.maxY) });
/*
 * Where the camera stands at first, and where it goes to show some cards of the map: all of the map where that can be
 * read, or else as much as can be around those, beginning at the first of them where they do not fit either.
 */
export function fitTo(size: Size, box: Box, some: Box): CameraTarget {
  const room = roomOf(size), whole = fitOf(room, box);
  if (whole >= READABLE) return centred(size, box, Math.min(whole, FIRST_MOST), { x: half(box.minX + box.maxX), y: half(box.minY + box.maxY) });
  /* A map that is only too long is read down: all of its columns are there, and none is cut. */
  const across = room.width / Math.max(1, box.maxX - box.minX), zoom = across >= READABLE ? Math.min(across, 1) : clamp(fitOf(room, some), READABLE, 1), [wide, high] = [half(room.width) / zoom, half(room.height) / zoom];
  const middle = (first: number, last: number, most: number): number => (last - first <= most + most ? half(first + last) : first + most);
  return centred(size, box, zoom, { x: middle(some.minX, some.maxX, wide), y: middle(some.minY, some.maxY, high) });
}
/* The camera with a box of the map in sight: moved by no more than that takes, so that what was looked at stays where it was. Of what does not fit, the beginning is shown. */
export function reveal(camera: CameraTarget, size: Size, box: Box): CameraTarget {
  const { zoom } = camera;
  /* `at` is where the map's own nought stands on the stage, and `low` to `high` what its tools leave free. */
  const shift = (at: number, from: number, to: number, low: number, high: number): number => {
    const [first, last] = [at + from * zoom, at + to * zoom];
    return first < low || last - first > high - low ? low - first : Math.min(0, high - last);
  };
  return {
    zoom,
    panX: camera.panX + shift(half(size.width) + camera.panX, box.minX, box.maxX, STAGE_INSETS.left, size.width - STAGE_INSETS.right),
    panY: camera.panY + shift(half(size.height) + camera.panY, box.minY, box.maxY, STAGE_INSETS.top, size.height - STAGE_INSETS.bottom)
  };
}
/* The camera held to the map, so that no drag and no press loses all of it: at least this much of it stays in sight. */
const KEPT = 80;
export function heldTo(camera: CameraTarget, size: Size, box: Box): CameraTarget {
  const hold = (pan: number, length: number, first: number, last: number): number => clamp(pan, KEPT - half(length) - last * camera.zoom, half(length) - KEPT - first * camera.zoom);
  return { zoom: camera.zoom, panX: hold(camera.panX, size.width, box.minX, box.maxX), panY: hold(camera.panY, size.height, box.minY, box.maxY) };
}
/* How many columns are past each side of the stage, or cut by it, and whether the map goes on above and below. */
export interface Beyond { readonly left: number; readonly right: number; readonly up: boolean; readonly down: boolean }
/* A column that shows all of its cards but a hair is not said to be cut. */
const HAIR = 4;
export function beyond(camera: CameraTarget, size: Size, heads: readonly Pick<Head, 'x'>[], box: Box): Beyond {
  const [x, y] = [half(size.width) + camera.panX, half(size.height) + camera.panY];
  return {
    left: heads.filter(one => x + one.x * camera.zoom < -HAIR).length, right: heads.filter(one => x + (one.x + CARD_W) * camera.zoom > size.width + HAIR).length,
    up: y + box.minY * camera.zoom < STAGE_INSETS.top - ZOOM.max, down: y + box.maxY * camera.zoom > size.height + HAIR
  };
}
