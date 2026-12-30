/*
 * The small charts beside a figure (NX-9, ADR-131): which way it went, how a whole divides, and how far apart half and
 * nearly all of something are. Each repeats what the words beside it say, so none of them is read out.
 */
import type { ReactElement } from 'react';

import { linePlan, smallColumns } from './scale.ts';

const WIDE = 84;
const TALL = 26;
const DOT = 2.25;
/* A line for what is read at moments, columns for what is counted between them. One that is not known is a gap. */
export function Spark({ values, isCounted = false }: { readonly values: readonly (number | null)[]; readonly isCounted?: boolean }): ReactElement {
  const size = { width: WIDE, height: TALL };
  const line = isCounted ? null : linePlan(values, size);
  return (
    <svg className="ws-spark" width={WIDE} height={TALL} viewBox={`0 0 ${WIDE} ${TALL}`} aria-hidden="true" focusable="false">
      {line ? <path className="ws-spark-line" d={line.path} /> : null}
      {line?.end ? <circle className="ws-spark-end" cx={line.end.x} cy={line.end.y} r={DOT} /> : null}
      {isCounted ? smallColumns(values, size).map((one, at) => one && <rect key={one.x} className="ws-spark-column" data-none={values[at] ? undefined : ''} {...one} />) : null}
    </svg>
  );
}

/* How surely a part is what it counts, by its texture: whole is observed, striped is still to be validated, dotted is its author's word, an outline is not known. */
export interface Part { readonly key: string; readonly count: number; readonly fill: string; readonly texture?: 'striped' | 'dashed' | 'dotted' | 'outline' | undefined; readonly isDim?: boolean }
/* A whole in parts, each as wide as its share of `of` and no wider, so that a small one is not overstated. */
export function Parts({ parts, of }: { readonly parts: readonly Part[]; readonly of?: number }): ReactElement {
  const rest = (of ?? 0) - parts.reduce((sum, one) => sum + one.count, 0);
  return (
    <span className="ws-parts" aria-hidden="true">
      {parts.filter(one => one.count).map(({ key, count, fill, texture, isDim }) => <span key={key} className="ws-part" data-fill={fill} data-texture={texture} data-dim={isDim ? '' : undefined} style={{ flexGrow: count }} />)}
      {rest > 0 ? <span className="ws-part-rest" style={{ flexGrow: rest }} /> : null}
    </span>
  );
}

const FULL = 100;
/* From what half of them took at the most to what nearly all did, on a scale that several share. */
export function Range({ half, most, of }: { readonly half: number; readonly most: number; readonly of: number }): ReactElement {
  const at = (value: number): string => `${(FULL * value) / Math.max(1, of)}%`;
  return (
    <span className="ws-range" aria-hidden="true">
      <span className="ws-range-bar" style={{ left: at(half), width: at(most - half) }} /><span className="ws-range-half" style={{ left: at(half) }} />
    </span>
  );
}
