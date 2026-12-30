/*
 * The time under Neural's map: a bar over the instants at which something changed, with a mark up for what came and one
 * down for what went, a place on it for the moment that is looked at and one for the moment that it is compared with; and
 * the row of what happened, which opens under the map. The instants stand as far apart as they are many, not as they lie
 * in time: a minute can hold several, and a month none. A source that keeps no past has the row alone, and says so.
 */
import { useId, useState } from 'react';
import type { CSSProperties, ReactElement, ReactNode } from 'react';

import { When, formatInstant } from '../assets/AssetPages.tsx';
import { CHANGE_WORDS, momentsWith } from './bench-model.ts';
import type { Step } from './bench-model.ts';
import { ChangeSign, Choice, IconButton, ToolIcon } from './bench-parts.tsx';

export const momentText = (at: string): string => formatInstant(at, true);
/* The moment looked at, and the one that it is compared with; none is now. */
export interface Moments { readonly at: string | null; readonly against: string | null }
export interface Past extends Moments { readonly steps: readonly Step[]; readonly onChange: (next: Partial<Moments>) => void }

const NOW = 'Now';
/* The place of a moment in the row of them; now is after the last. */
const placeOf = (moments: readonly Step[], at: string | null): number => (at === null ? moments.length : moments.findIndex(one => one.at === at));
/* To another moment; two that would be the same are no comparison. */
const goTo = ({ at, against, onChange }: Past, next: string | null): void => { if (next !== at) onChange({ at: next, ...(next === against && { against: null }) }); };

/* The two moments chosen from lists, for whoever wants one by its date. */
export function MomentChoices(past: Past): ReactElement {
  const { steps, at, against, onChange } = past;
  const option = ({ at: value, said }: Step): { readonly value: string; readonly label: string } => ({ value, label: `${momentText(value)}${said ? `: ${said}` : ''}` });
  return (
    <>
      <Choice isInline label="As of" value={at ?? ''} onChange={value => goTo(past, value || null)} options={[{ value: '', label: NOW },...momentsWith(steps, at).map(option).reverse()]} />
      <Choice isInline label="Compare with" value={against ?? ''} onChange={value => onChange({ against: value || null })}
        options={[{ value: '', label: 'Nothing' },...momentsWith(steps, against).filter(one => one.at !== at).map(option).reverse()]} />
    </>
  );
}

/* ---- The bar ---- */

const HIGH = 10;
const LEAST = 3;
/* From this many on the marks are drawn fine, so that they do not run into one. */
const MANY = 80;
/* The marks as one line for what came and one for what went: the more of it at an instant, the longer, and never so long that the others are lost beside it. */
function Marks({ moments }: { readonly moments: readonly Step[] }): ReactElement {
  const most = Math.log2(1 + Math.max(1, ...moments.flatMap(({ came, went }) => [came, went])));
  const mark = (count: number, sign: -1 | 1, at: number): string => (count ? `M${at} ${HIGH}v${sign * (LEAST + (HIGH - LEAST) * Math.log2(1 + count) / most)}` : '');
  return (
    <svg className="ws-time-marks" data-many={moments.length > MANY || undefined} viewBox={`0 0 ${moments.length} ${HIGH + HIGH}`} preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <path className="ws-time-still" d={`M0 ${HIGH}h${moments.length}`} />
      <path data-change="began" d={moments.map(({ came }, at) => mark(came, -1, at)).join('')} />
      <path data-change="ended" d={moments.map(({ went }, at) => mark(went, 1, at)).join('')} />
    </svg>
  );
}
function Track(past: Past): ReactElement {
  const { steps, at, against, onChange } = past;
  const moments = momentsWith(momentsWith(steps, at), against), last = moments.length;
  const range = (value: string | null, name: string, choose: (next: string | null) => void): ReactElement => {
    const place = placeOf(moments, value), one = moments[place];
    return (
      <input type="range" className="ws-time-range" data-of={name === COMPARED ? 'against' : 'at'} min={0} max={last} step={1} value={place} aria-label={name}
        aria-valuetext={one ? `${momentText(one.at)}${one.said ? `: ${one.said}` : ''}` : NOW} onChange={event => choose(moments[Number(event.target.value)]?.at ?? null)} />
    );
  };
  const [from, to] = [placeOf(moments, against), placeOf(moments, at)].sort((a, b) => a - b);
  return (
    <div className="ws-time-track" style={{ '--ws-from': (from ?? 0) / last, '--ws-to': (to ?? 0) / last } as CSSProperties} data-between={against === null ? undefined : 'true'}>
      <Marks moments={moments} />
      {/* Now is no moment to compare with: it is what every other is compared with. */}
      {against === null ? null : range(against, COMPARED, next => { if (next !== null && next !== at) onChange({ against: next }); })}
      {range(at, LOOKED, next => goTo(past, next))}
    </div>
  );
}
const LOOKED = 'The moment looked at';
const COMPARED = 'The moment it is compared with';

/* ---- The row of what happened ---- */

export interface Happened extends Step { readonly key: string }
function Strip({ events, chosen, onEvent, id }: { readonly events: readonly Happened[]; readonly chosen: string | null; readonly onEvent: (one: Happened) => void; readonly id: string }): ReactElement {
  return (
    <ol className="ws-time-strip" id={id} aria-label="What happened, the latest first" tabIndex={-1}>
      {events.map(one => (
        <li key={one.key}>
          <button type="button" className="ws-time-event" aria-pressed={one.key === chosen} onClick={() => onEvent(one)}>
            <span className="ws-time-when"><When at={one.at} />{one.came ? <span data-change="began"><ChangeSign change="began" />{one.came}<span className="ws-sr"> {CHANGE_WORDS.began[0].toLowerCase()}</span></span> : null}
              {one.went ? <span data-change="ended"><ChangeSign change="ended" />{one.went}<span className="ws-sr"> {CHANGE_WORDS.ended[0].toLowerCase()}</span></span> : null}</span>
            <span className="ws-time-said">{one.said || 'A relation began or ended'}</span>
          </button>
        </li>
      ))}
    </ol>
  );
}

/* How many of what happened the row has: the list and the timeline have all of it. */
const STRIP_MOST = 120;
export interface TimeProps {
  readonly past: Past | null;
  /* What is said where there is no past, or none yet; and the way to one, if there is one. */
  readonly note: ReactNode;
  readonly events: readonly Happened[];
  readonly chosen: string | null;
  readonly onEvent: (one: Happened) => void;
}
export function TimeBar({ past, note, events, chosen, onEvent }: TimeProps): ReactElement {
  const id = useId(), [isOpen, setOpen] = useState(false);
  const moments = past ? momentsWith(past.steps, past.at) : [], place = past ? placeOf(moments, past.at) : 0;
  const isMoving = past !== null && moments.length > 0;
  return (
    <div className="ws-time" role="group" aria-label="Time">
      {isOpen && events.length ? <Strip id={id} events={events.slice(0, STRIP_MOST)} chosen={chosen} onEvent={onEvent} /> : null}
      <div className="ws-time-bar">
        {isMoving ? (
          <>
            <IconButton tool="back" name="Earlier" isOff={place === 0} onPress={() => goTo(past, moments[place - 1]?.at ?? null)} />
            <IconButton tool="forward" name="Later" isOff={past.at === null} onPress={() => goTo(past, moments[place + 1]?.at ?? null)} />
            <Track {...past} />
            <p className="ws-time-now">{past.against ? <><When at={past.against} /> and </> : null}<b>{past.at ? <When at={past.at} /> : NOW}</b></p>
          </>
        ) : <p className="ws-time-note">{note}</p>}
        {events.length ? (
          <button type="button" className="ws-neural-button" aria-expanded={isOpen} aria-controls={isOpen ? id : undefined} onClick={() => setOpen(now => !now)}><ToolIcon tool="timeline" /><span>What happened</span> <b>{events.length}</b></button>
        ) : null}
      </div>
    </div>
  );
}
