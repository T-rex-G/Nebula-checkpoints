/*
 * How a number divides, and the way to one part of it (NX-8, ADR-128): a bar in which each part is as wide as its share,
 * and under it a button for each that says how many it is and narrows the page to it. The bar is for the eye alone, and
 * the buttons say all of it. A part that has none keeps its place, so that a state is always found at the same spot.
 */
import type { ReactElement } from 'react';

import { ToneIcon } from '../assets/AssetPages.tsx';
import type { Look } from '../assets/assets-model.ts';

/* `isUnsure` where what the part counts is not known to be so: striped, as what is still to be confirmed is everywhere. */
export interface Share<K extends string> { readonly key: K; readonly label: string; readonly count: number; readonly look: Look; readonly isUnsure?: boolean }

export function ShareBar<K extends string>({ name, shares, chosen, onChoose }: {
  readonly name: string; readonly shares: readonly Share<K>[]; readonly chosen: K | null; readonly onChoose: (key: K | null) => void;
}): ReactElement {
  const all = shares.reduce((sum, one) => sum + one.count, 0);
  return (
    <div className="ws-split-block">
      {all ? (
        <div className="ws-split" aria-hidden="true">
          {shares.filter(one => one.count).map(one => (
            <span key={one.key} className="ws-split-part" data-tone={one.look.tone} data-sure={String(!one.isUnsure)} data-dim={chosen !== null && chosen !== one.key} style={{ flexGrow: one.count }} />
          ))}
        </div>
      ) : null}
      <div className="ws-toggles" role="group" aria-label={name}>
        <button type="button" className="ws-toggle" aria-pressed={chosen === null} onClick={() => onChoose(null)}>All <b>{all}</b></button>
        {shares.map(({ key, label, count, look }) => (
          <button key={key} type="button" className="ws-toggle" aria-pressed={chosen === key} data-tone={look.tone} onClick={() => onChoose(chosen === key ? null : key)}>
            <ToneIcon glyph={look.glyph} />{label} <b>{count}</b>
          </button>
        ))}
      </div>
    </div>
  );
}
