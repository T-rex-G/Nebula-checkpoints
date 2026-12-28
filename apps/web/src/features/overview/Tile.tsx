/*
 * One figure at the head of a page (NX-9), drawn the same everywhere: what it is, how much, what that is measured against
 * in a few words, and behind a button of its own what it means and what it does not say. The whole tile is one way to what
 * it counts, with one name for a screen reader. A figure that is not known says so, and is never a nought.
 */
import type { ReactElement, ReactNode } from 'react';

import { About } from '../../components/controls.tsx';

export const count = (value: number): string => value.toLocaleString('en');

/* What a tile's figure opens: a link, or a button on the page that has the list itself, of the class given. */
export type Opens = (content: ReactNode, name: string, className: string) => ReactElement;
export interface TileProps {
  readonly label: string; readonly about: ReactNode;
  /* The figure, or a word that is one, null where it is not known; whether it is at least that; and what it is a part of where that belongs to it. */
  readonly value: number | string | null; readonly isAtLeast?: boolean; readonly of?: number | undefined;
  readonly change?: ReactNode; readonly note?: ReactNode; readonly drawing?: ReactNode;
  /* Where there is something to open, and what that is in a sentence. */
  readonly opens?: Opens | null; readonly see?: string;
}
export function Tile({ label, about, value, isAtLeast = false, of, change, note, drawing, opens = null, see = '' }: TileProps): ReactElement {
  const whole = of === undefined ? '' : ` of ${count(of)}`;
  const figure = typeof value === 'number' ? count(value) : value;
  const said = figure === null ? 'unknown' : `${isAtLeast ? 'at least ' : ''}${figure}${whole}`;
  const drawn = figure === null ? <span className="ws-kpi-figure" data-words="">Unknown</span> : (
    <span className="ws-kpi-figure">{isAtLeast ? <small>at least </small> : null}{figure}{whole ? <small>/{count(of ?? 0)}</small> : null}</span>
  );
  return (
    <li className="ws-kpi" data-none={value ? undefined : ''}>
      <p className="ws-kpi-label">{label}</p>
      <About of={label}>{about}</About>
      <div className="ws-kpi-main">{opens ? opens(drawn, `${label}: ${said}. ${see}`, 'ws-kpi-link') : drawn}{drawing}</div>
      {change ? <p className="ws-kpi-change">{change}</p> : null}
      {note ? <p className="ws-kpi-note">{note}</p> : null}
    </li>
  );
}

/* The tiles of a page in one band, laid out by the room that it has: six, or four. */
export const Tiles = ({ name, children }: { readonly name: string; readonly children: ReactNode }): ReactElement =>
  <div className="ws-room"><ul className="ws-kpis" aria-label={name}>{children}</ul></div>;
