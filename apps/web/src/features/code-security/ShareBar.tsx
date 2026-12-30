/*
 * How a number divides, and the way to one part of it (NX-8, ADR-128): a bar in which each part is as wide as its share,
 * and under it a button for each that says how many it is and narrows the page to it. The bar is for the eye alone, and
 * the buttons say all of it. A part that has none keeps its place, so that a state is always found at the same spot.
 *
 * A severity is drawn on its own scale. How a thing stands is drawn in ink and told by its texture, since the colour of
 * a state is for a glyph and never for a bar (ADR-131). The button of a part has the mark that its part of the bar has.
 */
import type { ReactElement } from 'react';

import { Swatch } from '../../components/charts/Columns.tsx';
import { Parts } from '../../components/charts/marks.tsx';
import type { Part } from '../../components/charts/marks.tsx';
import type { Look, Tone } from '../assets/assets-model.ts';

/* `isUnsure` where what the part counts is not known to be so: an outline, as what is not known is everywhere. */
export interface Share<K extends string> { readonly key: K; readonly label: string; readonly count: number; readonly look: Look; readonly isUnsure?: boolean }

const DRAWN: Readonly<Record<Tone, Pick<Part, 'fill' | 'texture'>>> = Object.freeze({
  good: { fill: 'ink' }, neutral: { fill: 'ink', texture: 'dotted' }, serious: { fill: 'ink', texture: 'striped' }, warning: { fill: 'ink', texture: 'striped' }, critical: { fill: 'ended' },
  info: { fill: 'ink', texture: 'dashed' }, pending: { fill: 'ink', texture: 'outline' }
});
const drawnAs = ({ look, isUnsure }: Pick<Share<string>, 'look' | 'isUnsure'>): Pick<Part, 'fill' | 'texture'> => (look.severity ? { fill: look.severity } : DRAWN[isUnsure ? 'pending' : look.tone]);

export function ShareBar<K extends string>({ name, shares, chosen, onChoose }: {
  readonly name: string; readonly shares: readonly Share<K>[]; readonly chosen: K | null; readonly onChoose: (key: K | null) => void;
}): ReactElement {
  const all = shares.reduce((sum, one) => sum + one.count, 0);
  return (
    <div className="ws-split-block">
      {all ? <Parts parts={shares.map(one => ({ key: one.key, count: one.count, isDim: chosen !== null && chosen !== one.key, ...drawnAs(one) }))} /> : null}
      <div className="ws-toggles" role="group" aria-label={name}>
        <button type="button" className="ws-toggle" aria-pressed={chosen === null} onClick={() => onChoose(null)}>All <b>{all}</b></button>
        {shares.map(one => (
          <button key={one.key} type="button" className="ws-toggle" aria-pressed={chosen === one.key} onClick={() => onChoose(chosen === one.key ? null : one.key)}>
            <Swatch {...drawnAs(one)} />{one.label} <b>{one.count}</b>
          </button>
        ))}
      </div>
    </div>
  );
}
