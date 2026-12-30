/*
 * Columns by day or by week (NX-9, ADR-131): what came stands on a line of nought and what went hangs from it, or
 * several parts stand on one another. A bucket of which nothing is known is a gap, and one with something that could not
 * be compared has a ring under it; neither is drawn as nought.
 *
 * It is read by a pointer, a finger or the keyboard alike: one stop for the Tab key, the arrows from bucket to bucket,
 * Home and End to its ends, Enter for the bucket itself, Escape to put the reading away. The same numbers are in a table
 * under it, which says all of it without the drawing.
 */
import { useId, useLayoutEffect, useRef, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent, ReactElement } from 'react';

import { axisFor, bucketAt, columnsPlan, namedOf, type ColumnsPlan, type Size, type Stack } from './scale.ts';

/* One kind of thing that is counted: on which side it stands, and how it is drawn (`fill` and `texture` are charts.css's). */
export interface Series<K extends string> { readonly key: K; readonly label: string; readonly side: 'up' | 'down'; readonly fill: string; readonly texture?: 'striped' }
export interface ColumnBucket<K extends string> {
  readonly short: string; readonly full: string;
  /* Null where nothing is known of it, or not how much there is of one kind, and `note` then says why. */
  readonly values: Totals<K>;
  readonly isRinged?: boolean; readonly note?: string | null;
}
interface ColumnsProps<K extends string> {
  /* What the chart is of, as a screen reader says it. */
  readonly name: string;
  readonly series: readonly Series<K>[]; readonly off: ReadonlySet<K>; readonly buckets: readonly ColumnBucket<K>[];
  readonly onOpen?: ((at: number) => void) | undefined;
}

export const Swatch = ({ fill, texture }: { readonly fill: string; readonly texture?: string | undefined }): ReactElement => <span className="ws-swatch-mark" data-fill={fill} data-texture={texture} aria-hidden="true" />;

const TEXT_AS_IT_COMES = 16;
/* The size a box is shown at, and again whenever that changes; none before it is known. */
function useSize(): readonly [(node: HTMLDivElement | null) => void, Size | null] {
  const [node, setNode] = useState<HTMLDivElement | null>(null);
  const [size, setSize] = useState<Size | null>(null);
  useLayoutEffect(() => {
    if (!node) return undefined;
    const measure = (): void => setSize({ width: node.clientWidth, height: node.clientHeight, text: parseFloat(getComputedStyle(document.documentElement).fontSize) / TEXT_AS_IT_COMES });
    measure();
    const watch = new ResizeObserver(measure);
    watch.observe(node);
    return () => watch.disconnect();
  }, [node]);
  return [setNode, size];
}

/* How the reading was come by, and what opens the bucket then. */
type By = 'pointer' | 'touch' | 'keys';
const OPENS: Readonly<Record<By, string>> = Object.freeze({ pointer: 'Click to narrow the page', touch: 'Tap again to narrow the page', keys: 'Enter narrows the page' });
interface Reading { readonly at: number; readonly by: By }

const valueText = (value: number | null | undefined): string => (typeof value === 'number' ? value.toLocaleString('en') : 'Unknown');
/* All of a bucket in words: "Wed, Dec 9: 2 new, reappeared unknown, 8 verified resolved." */
function saidOf<K extends string>({ full, values, note }: ColumnBucket<K>, series: readonly Series<K>[]): string {
  const said = ({ key, label }: Series<K>): string => (values?.[key] === null ? `${label.toLowerCase()} unknown` : `${valueText(values?.[key])} ${label.toLowerCase()}`);
  const counts = values ? [series.map(said).join(', ')] : [];
  return `${full}: ${[...counts, note ?? (values ? null : 'Unknown')].filter(Boolean).join('. ')}.`;
}

const TIP_WIDE = 196;
const TIP_APART = 8;
/* Beside its bucket, on the side with more room, and never past the plot. */
function tipAt({ buckets, width }: ColumnsPlan, at: number): number {
  const bucket = buckets[at];
  if (!bucket) return 0;
  const isEarly = bucket.middle < width - bucket.middle;
  return Math.max(0, Math.min(width - TIP_WIDE, isEarly ? bucket.x + bucket.width + TIP_APART : bucket.x - TIP_WIDE - TIP_APART));
}

function Tip<K extends string>({ bucket, series, left, opens }: { readonly bucket: ColumnBucket<K>; readonly series: readonly Series<K>[]; readonly left: number; readonly opens: string | null }): ReactElement {
  const { full, values, note } = bucket;
  return (
    <div className="ws-tip" style={{ left, width: TIP_WIDE }}>
      <p className="ws-tip-title">{full}</p>
      {values ? series.map(one => (
        <p key={one.key} className="ws-tip-row"><Swatch fill={one.fill} texture={one.texture} />{one.label}<b>{valueText(values[one.key])}</b></p>
      )) : null}
      {note || !values ? <p className="ws-tip-note">{note ?? 'Unknown'}</p> : null}
      {opens ? <p className="ws-tip-note">{opens}</p> : null}
    </div>
  );
}

/* What is drawn once, whatever is read: the lines of the axis, the columns and the days under them. */
const RING = 3;
const RING_DOWN = 7;
const WORD_DOWN = 22;
const WORD_HALF = 18;
const FIGURE_LEFT = 8;
const FIGURE_DOWN = 4;
function Drawing<K extends string>({ plan, series, buckets, striped }: { readonly plan: ColumnsPlan; readonly series: readonly Series<K>[]; readonly buckets: readonly ColumnBucket<K>[]; readonly striped: string }): ReactElement {
  const sides = { up: series.filter(one => one.side === 'up'), down: series.filter(one => one.side === 'down') };
  const named = namedOf(buckets.length, (plan.right - plan.left) / plan.text);
  return (
    <>
      <defs>
        {series.filter(one => one.texture).map(one => (
          <pattern key={one.key} id={`${striped}-${one.key}`} width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <rect className="ws-fill ws-fill-under" data-fill={one.fill} width="5" height="5" /><rect className="ws-fill" data-fill={one.fill} width="2.5" height="5" />
          </pattern>
        ))}
      </defs>
      {plan.ticks.map(({ value, y }) => (
        <g key={value}>
          <line className="ws-gridline" data-nought={value === 0 ? '' : undefined} x1={plan.left} x2={plan.right} y1={y} y2={y} />
          <text className="ws-axis" x={plan.left - FIGURE_LEFT} y={y + FIGURE_DOWN * plan.text} textAnchor="end">{valueText(Math.abs(value))}</text>
        </g>
      ))}
      {plan.buckets.map((one, at) => {
        const bucket = buckets[at];
        return bucket && (
          <g key={bucket.full}>
            {(['up', 'down'] as const).flatMap(side => sides[side].map(({ key, fill, texture }, nth) => {
              const path = one[side][nth];
              return path ? <path key={key} className={texture ? undefined : 'ws-fill'} data-fill={fill} fill={texture ? `url(#${striped}-${key})` : undefined} d={path} /> : null;
            }))}
            {bucket.isRinged ? <circle className="ws-ring" cx={one.middle} cy={plan.bottom + RING_DOWN} r={RING} /> : null}
            {named.has(at) ? <text className="ws-axis" x={Math.min(one.middle, plan.width - WORD_HALF * plan.text)} y={plan.bottom + WORD_DOWN * plan.text} textAnchor="middle">{bucket.short}</text> : null}
          </g>
        );
      })}
    </>
  );
}

export function Columns<K extends string>({ name, series, off, buckets, onOpen }: ColumnsProps<K>): ReactElement {
  const id = useId();
  const [box, size] = useSize();
  const [reading, setReading] = useState<Reading | null>(null);
  /* A press tells of no kind of pointer in every browser; what went down before it does. */
  const finger = useRef(false);
  const shown = series.filter(one => !off.has(one.key));
  const stackOf = (of: readonly Series<K>[]) => ({ values }: ColumnBucket<K>): Stack => {
    const side = (which: 'up' | 'down'): readonly number[] => of.filter(one => one.side === which).map(one => values?.[one.key] ?? 0);
    return { up: side('up'), down: side('down') };
  };
  /* The axis is of all there is, so that what is left does not jump when a part is put out of sight. */
  const axis = axisFor(buckets.map(stackOf(series)), series.some(one => one.side === 'down'));
  const plan = size?.width ? columnsPlan(buckets.map(stackOf(shown)), size, axis) : null;
  const last = buckets.length - 1;
  /* A later answer can have fewer buckets than the one that was read. */
  const at = reading && Math.min(reading.at, last);
  const [read, column] = at === null ? [undefined, undefined] : [buckets[at], plan?.buckets[at]];

  const under = ({ clientX, currentTarget }: { readonly clientX: number; readonly currentTarget: HTMLDivElement }): number =>
    (plan ? bucketAt(plan, clientX - currentTarget.getBoundingClientRect().left) : 0);
  const keyed = (event: ReactKeyboardEvent<HTMLDivElement>): void => {
    const now = at ?? last;
    const to: Readonly<Record<string, number>> = { ArrowLeft: now - 1, ArrowRight: now + 1, ArrowDown: now - 1, ArrowUp: now + 1, Home: 0, End: last };
    const next = to[event.key];
    if (next !== undefined) {
      event.preventDefault();
      setReading({ at: Math.max(0, Math.min(last, next)), by: 'keys' });
    } else if (event.key === 'Enter' && at !== null && onOpen) {
      event.preventDefault();
      onOpen(at);
    } else if (event.key === 'Escape' && reading) {
      event.stopPropagation();
      setReading(null);
    }
  };
  return (
    <div ref={box} className="ws-chart" role="slider" tabIndex={0} aria-label={name} aria-describedby={id} aria-valuemin={1} aria-valuemax={buckets.length} aria-valuenow={(at ?? last) + 1}
      aria-valuetext={read ? saidOf(read, shown) : 'None chosen. The arrow keys go from one to the next.'}
      onKeyDown={keyed} onFocus={event => { if (event.currentTarget.matches(':focus-visible')) setReading(now => now ?? { at: last, by: 'keys' }); }} onBlur={() => setReading(null)}
      onPointerDown={event => { finger.current = event.pointerType !== 'mouse'; }}
      onPointerMove={event => { if (event.pointerType === 'mouse') setReading({ at: under(event), by: 'pointer' }); }}
      onPointerLeave={event => { if (event.pointerType === 'mouse') setReading(null); }}
      onClick={event => {
        const pressed = under(event);
        if (finger.current && pressed !== at) setReading({ at: pressed, by: 'touch' });
        else onOpen?.(pressed);
      }}>
      <span id={id} className="ws-sr">The same numbers are in the table below.{onOpen ? ' Enter narrows the page to the days chosen.' : ''}</span>
      {plan ? (
        <svg className="ws-chart-plot" width={plan.width} height={plan.height} viewBox={`0 0 ${plan.width} ${plan.height}`} aria-hidden="true" focusable="false">
          {column ? <rect className="ws-cursor" x={column.x} y={plan.top} width={column.width} height={plan.bottom - plan.top} /> : null}
          <Drawing plan={plan} series={shown} buckets={buckets} striped={id} />
        </svg>
      ) : null}
      {plan && read && at !== null && reading ? <Tip bucket={read} series={shown} left={tipAt(plan, at)} opens={onOpen ? OPENS[reading.by] : null} /> : null}
    </div>
  );
}

/* How much there is of each kind; null where that is not known, of one of them or of all. */
export type Totals<K extends string> = Readonly<Record<K, number | null>> | null;
/* What each colour of a chart stands for and how much there is of it: a button that puts it out of sight, and says that it is. */
export function Legend<K extends string>({ series, totals, off, onToggle }: {
  readonly series: readonly Series<K>[]; readonly totals: Totals<K>; readonly off: ReadonlySet<K>; readonly onToggle: (key: K) => void;
}): ReactElement {
  return (
    <>
      {series.map(({ key, label, fill, texture }) => (
        <button key={key} type="button" className="ws-legend-one" aria-pressed={!off.has(key)} onClick={() => onToggle(key)}>
          <Swatch fill={fill} texture={texture} />{label}<b>{valueText(totals?.[key])}</b>
        </button>
      ))}
    </>
  );
}

/* The chart in numbers, the latest first. */
export function ColumnTable<K extends string>({ caption, first, series, buckets, noteHead }: {
  readonly caption: string; readonly first: string; readonly series: readonly Series<K>[]; readonly buckets: readonly ColumnBucket<K>[]; readonly noteHead: string | null;
}): ReactElement {
  return (
    <details className="ws-commit ws-chart-table">
      <summary>Show as table</summary>
      {/* It scrolls, so the keyboard has to reach it. */}
      <div className="ws-chart-rows" role="group" aria-label={caption} tabIndex={0}>
        <table className="ws-table">
          <caption className="ws-sr">{caption}</caption>
          <thead><tr><th scope="col">{first}</th>{series.map(one => <th key={one.key} scope="col" className="ws-num">{one.label}</th>)}{noteHead ? <th scope="col">{noteHead}</th> : null}</tr></thead>
          <tbody>
            {[...buckets].reverse().map(({ full, values, note }) => (
              <tr key={full}>
                <th scope="row">{full}</th>
                {values ? series.map(one => <td key={one.key} className="ws-num">{valueText(values[one.key])}</td>) : <td className="ws-num ws-muted" colSpan={series.length}>Unknown</td>}
                {noteHead ? <td className="ws-muted">{note}</td> : null}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}
