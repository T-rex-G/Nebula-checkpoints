/*
 * Where the marks of a chart go, worked out before anything is drawn, so that it can be checked without a page
 * (ADR-131): columns that stand on a line of nought and hang from it, and a small line. What a mark says, how it looks
 * and where it leads is the chart's own. No DOM here.
 *
 * Each is planned for the size it is shown at, one unit to a pixel. A box stretched to its card would take its words
 * and strokes with it, to a smudge on a phone and a shout on a wide screen.
 */

/* ---- The axis ------------------------------------------------------------------------------------------------ */

/* About so many steps to an axis, both sides together, and each is 1, 2 or 5 times a power of ten. */
const LINES = 7;
const TWO = 2;
const FIVE = 5;
const TEN = 10;
const SIZES: readonly number[] = Object.freeze([1, TWO, FIVE, TEN]);
export function stepOf(most: number, lines = LINES): number {
  const least = Math.max(1, most / lines);
  const power = TEN ** Math.floor(Math.log10(least));
  return power * (SIZES.find(size => least / power <= size) ?? TEN);
}

/* How far an axis goes to either side of nought, and what its lines stand at, the lowest first. */
export interface Axis { readonly up: number; readonly down: number; readonly ticks: readonly number[] }
/* One step for both sides, so a finding is as tall below the line as above it. Where a chart has two sides, one with nothing on it still has room for a step. */
export function axisOf(mostUp: number, mostDown: number, isTwoSided: boolean): Axis {
  const step = stepOf(mostUp + mostDown);
  const [above, below] = [Math.max(1, Math.ceil(mostUp / step)), isTwoSided ? Math.max(1, Math.ceil(mostDown / step)) : 0];
  return { up: above * step, down: below * step, ticks: Array.from({ length: above + below + 1 }, (_, at) => (at - below) * step) };
}

/* ---- Columns --------------------------------------------------------------------------------------------------- */

/* What stands on the line of one bucket and what hangs from it, each from the line outwards. */
export interface Stack { readonly up: readonly number[]; readonly down: readonly number[] }
/* And how large the reader has text, 1 as it comes: words and figures then need as much more room. */
export interface Size { readonly width: number; readonly height: number; readonly text?: number }
export interface Bucket {
  /* The whole room of the bucket, so that a pointer or a finger need not meet a column a few pixels wide; and the middle of it. */
  readonly x: number; readonly width: number; readonly middle: number;
  /* Its marks as paths, as its stack has them: null for one of nothing. */
  readonly up: readonly (string | null)[]; readonly down: readonly (string | null)[];
}
export interface ColumnsPlan extends Required<Size> {
  readonly left: number; readonly right: number; readonly top: number; readonly bottom: number;
  readonly zero: number;
  readonly ticks: readonly { readonly value: number; readonly y: number }[];
  readonly buckets: readonly Bucket[];
}

/* What is left free around the plot: for the figures of its axis, over it, for the days under it, and at its end. */
const FIGURES_ROOM = 28;
const END_ROOM = 4;
const TOP_ROOM = 8;
const DAYS_ROOM = 26;
/* A column takes this much of its bucket, within bounds; and the hair between two parts of one. */
const SHARE = 0.62;
const THINNEST = 2;
const WIDEST = 36;
const HAIR = 1;
const CORNER = 2;
const HALF = 0.5;
const TENTHS = 10;
/* To a tenth of a pixel, so that a path stays short. */
const round = (value: number): number => Math.round(value * TENTHS) / TENTHS;

/* One part from `near`, by the line, to `far`: rounded at the far end where it is the last of its side. */
function part(x: number, wide: number, near: number, far: number, isLast: boolean): string {
  const way = Math.sign(near - far);
  const corner = isLast ? Math.min(CORNER, wide * HALF, Math.abs(near - far)) : 0;
  const [left, right, base, end, turn] = [round(x), round(x + wide), round(near), round(far), round(far + way * corner)];
  return `M${left},${base}V${turn}Q${left},${end} ${round(left + corner)},${end}H${round(right - corner)}Q${right},${end} ${right},${turn}V${base}Z`;
}

const total = (list: readonly number[]): number => list.reduce((sum, one) => sum + one, 0);
/* An axis that holds every stack. It is asked for apart from the plan, so that it stays as it is while a part of them is not shown. */
export const axisFor = (stacks: readonly Stack[], isTwoSided: boolean): Axis =>
  axisOf(Math.max(0, ...stacks.map(one => total(one.up))), Math.max(0, ...stacks.map(one => total(one.down))), isTwoSided);

export function columnsPlan(stacks: readonly Stack[], { width, height, text = 1 }: Size, axis: Axis): ColumnsPlan {
  const [left, right, top, bottom] = [FIGURES_ROOM * text, width - END_ROOM, TOP_ROOM * text, height - DAYS_ROOM * text];
  const unit = (bottom - top) / (axis.up + axis.down);
  const zero = top + axis.up * unit;
  const room = (right - left) / Math.max(1, stacks.length);
  const wide = Math.max(THINNEST, Math.min(WIDEST, room * SHARE));
  const side = (values: readonly number[], x: number, way: 1 | -1): readonly (string | null)[] => {
    const last = values.findLastIndex(Boolean);
    return values.map((value, at) => {
      if (!value) return null;
      const before = total(values.slice(0, at));
      const near = zero - way * (before * unit + (at && before ? HAIR : 0));
      const far = zero - way * (before + value) * unit;
      /* However little it is, it is seen. */
      return part(x, wide, near, Math.abs(near - far) < 1 ? near - way : far, at === last);
    });
  };
  return {
    width, height, text, left, right, top, bottom, zero: round(zero), ticks: axis.ticks.map(value => ({ value, y: round(zero - value * unit) })),
    buckets: stacks.map((one, at) => {
      const x = left + at * room;
      const start = x + (room - wide) * HALF;
      return { x: round(x), width: round(room), middle: round(x + room * HALF), up: side(one.up, start, 1), down: side(one.down, start, -1) };
    })
  };
}

/* Which of so many buckets are named under the plot: the last, and as many before it, evenly, as their words have room for. */
const WORDS_ROOM = 58;
export function namedOf(count: number, width: number): ReadonlySet<number> {
  const every = Math.max(1, Math.ceil(count / Math.max(1, Math.floor(width / WORDS_ROOM))));
  return new Set(Array.from({ length: count }, (_, at) => at).filter(at => (count - 1 - at) % every === 0));
}
/* The bucket that a place along the plot is in, the nearest where it is beside them all. */
export const bucketAt = ({ left, right, buckets }: Pick<ColumnsPlan, 'left' | 'right' | 'buckets'>, x: number): number =>
  Math.max(0, Math.min(buckets.length - 1, Math.floor(((x - left) / (right - left)) * buckets.length)));

/* ---- Small charts ---------------------------------------------------------------------------------------------------- */

/* Columns on whole pixels with a hair between two: one of nothing is a hair on their foot, and one that is not known (null) is no mark. */
export function smallColumns(values: readonly (number | null)[], { width, height }: Size): readonly ({ readonly x: number; readonly y: number; readonly width: number; readonly height: number } | null)[] {
  const most = Math.max(1, ...values.filter(one => one !== null));
  const room = Math.max(TWO, Math.floor(width / Math.max(1, values.length)));
  const start = width - room * values.length;
  return values.map((value, at) => {
    if (value === null) return null;
    const tall = value ? Math.max(TWO, Math.round((value / most) * height)) : 1;
    return { x: start + at * room, y: height - tall, width: room - HAIR, height: tall };
  });
}

/* Left free at each edge, so that neither the stroke nor the dot at its end is cut. */
const EDGE = 3;
/*
 * A line through what was read at so many moments, straight between two of them, since nothing is known of what was
 * between. One that is not known (null) is a gap. Its lowest reading stands at its foot: it tells which way a figure
 * went and not how much it is, which the figure beside it says.
 */
export function linePlan(values: readonly (number | null)[], { width, height }: Size): { readonly path: string; readonly end: { readonly x: number; readonly y: number } | null } {
  const known = values.filter(one => one !== null);
  const [least, most] = [Math.min(...known), Math.max(...known)];
  const across = (width - EDGE - EDGE) / Math.max(1, values.length - 1);
  const at = (value: number, index: number): { readonly x: number; readonly y: number } => ({
    x: round(EDGE + index * across), y: round(most === least ? height * HALF : height - EDGE - ((value - least) / (most - least)) * (height - EDGE - EDGE))
  });
  const path = values.map((value, index) => {
    if (value === null) return '';
    const { x, y } = at(value, index);
    return `${index > 0 && values[index - 1] !== null ? 'L' : 'M'}${x},${y}`;
  }).join('');
  const last = values.findLastIndex(one => one !== null);
  const latest = values[last];
  return { path, end: latest === undefined || latest === null ? null : at(latest, last) };
}
