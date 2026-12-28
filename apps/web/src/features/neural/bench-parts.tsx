/*
 * The small parts that Neural's workbench is made of: the drawing of each kind of record, the shape of each severity,
 * the sign of each change, a select in one line, a panel that opens from its button, and a button that is a drawing.
 * A drawing is never the only thing that says something: its word stands beside it, or is the name of its button.
 */
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import type { ReactElement, ReactNode, RefObject } from 'react';

import type { Gravity } from '../assets/assets-model.ts';
import type { Change, Icon } from './bench-model.ts';

/* ---- Drawings, each on a square of 24, stroked ---- */

const RECORDS: Readonly<Record<Icon, string>> = Object.freeze({
  advisory: 'M12 3.6l7 2.9v5.1c0 4.2-2.9 7.6-7 8.9-4.1-1.3-7-4.7-7-8.9V6.5zM12 8.4v4M12 15.4v.1',
  text: 'M5 6h14M5 10.5h14M5 15h9',
  version: 'M12 3.5l7.5 4.1v8.8L12 20.5l-7.5-4.1V7.6zM4.5 7.6l7.5 4.2 7.5-4.2M12 11.8v8.7',
  part: 'M12 3.8l7.5 3.9L12 11.6 4.5 7.7zM4.5 12l7.5 3.9 7.5-3.9M4.5 16.2l7.5 3.9 7.5-3.9',
  repository: 'M18.5 3.5h-12A1.8 1.8 0 0 0 4.7 5.3v13.4a1.8 1.8 0 0 0 1.8 1.8h12zM4.7 17h13.8M9 7.5h5.5',
  commit: 'M3 12h5.5M15.5 12H21M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z',
  scan: 'M4 8V5.5A1.5 1.5 0 0 1 5.5 4H8M16 4h2.5A1.5 1.5 0 0 1 20 5.5V8M20 16v2.5a1.5 1.5 0 0 1-1.5 1.5H16M8 20H5.5A1.5 1.5 0 0 1 4 18.5V16M4 12h16',
  finding: 'M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM15.2 15.2L20 20M10.5 7.6v3.4M10.5 13.4v.1',
  place: 'M8.5 7.5L4 12l4.5 4.5M15.5 7.5L20 12l-4.5 4.5',
  decision: 'M5.5 20.5V4M5.5 4.5h11.8l-2.4 4 2.4 4H5.5',
  record: 'M6.5 3.5h11v17l-2.7-1.8-2.8 1.8-2.8-1.8-2.7 1.8zM9.5 8h5M9.5 11.5h5',
  result: 'M8.8 5H6.2v15.5h11.6V5h-2.6M8.8 3.5h6.4v3H8.8zM9 13.2l2.2 2.2 4-4.4',
  answer: 'M5 5.5h14v10h-7l-4 3.6v-3.6H5z',
  event: 'M5 4.5h14v15H5zM8.5 8.5h7M8.5 12h7M8.5 15.5h4',
  connection: 'M10 13.5a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.2 1.2M14 10.5a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.2-1.2',
  file: 'M6.5 3.5h7.5l4 4v13H6.5zM14 3.5v4h4',
  site: 'M12 20.2a8.2 8.2 0 1 0 0-16.4 8.2 8.2 0 0 0 0 16.4zM3.8 12h16.4M12 3.8c2.2 2.3 3.2 5 3.2 8.2s-1 5.9-3.2 8.2M12 3.8C9.8 6.1 8.8 8.8 8.8 12s1 5.9 3.2 8.2',
  proof: 'M8 19a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM10.9 12.1L19 4M15.5 7.5l2.5 2.5M13.4 9.6l1.8 1.8',
  policy: 'M5 7h7M16.5 7H19M5 12h2.5M12 12h7M5 17h7M16.5 17H19M14.2 5v4M9.8 10v4M14.2 15v4',
  check: 'M4 12h3.5l2-5 4 10 2.2-5H20'
});
const Drawing = ({ path, name }: { readonly path: string; readonly name: string }): ReactElement =>
  <svg className={name} viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d={path} /></svg>;
export const RecordIcon = ({ icon }: { readonly icon: Icon }): ReactElement => <Drawing path={RECORDS[icon]} name="ws-neural-icon" />;

const TOOLS = Object.freeze({
  back: 'M14.5 6l-6 6 6 6', forward: 'M9.5 6l6 6-6 6', up: 'M6 14.5l6-6 6 6', down: 'M6 9.5l6 6 6-6', closer: 'M12 6v12M6 12h12', further: 'M6 12h12',
  all: 'M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5', chosen: 'M12 4v3.5M12 16.5V20M4 12h3.5M16.5 12H20M12 14.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z', enlarge: 'M13.5 10.5L20 4M20 4h-5M20 4v5M10.5 13.5L4 20M4 20h5M4 20v-5',
  reduce: 'M20 4l-6.5 6.5M13.5 10.5h5M13.5 10.5v-5M4 20l6.5-6.5M10.5 13.5h-5M10.5 13.5v5', close: 'M6 6l12 12M18 6L6 18', refresh: 'M19.5 12a7.5 7.5 0 1 1-2.2-5.3M19.5 3.8v4.4h-4.4', filter: 'M4 6h16M7 12h10M10 18h4',
  search: 'M11 4.2a6.8 6.8 0 1 0 0 13.6 6.8 6.8 0 0 0 0-13.6zM15.9 15.9l4.4 4.4', map: 'M4 5h5v5H4zM15 5h5v5h-5zM15 14h5v5h-5zM9 7.5h6M12 7.5v9h3', list: 'M8.5 6.5H20M8.5 12H20M8.5 17.5H20M4.2 6.5h.1M4.2 12h.1M4.2 17.5h.1',
  timeline: 'M12 20.2a8.2 8.2 0 1 0 0-16.4 8.2 8.2 0 0 0 0 16.4zM12 7.5V12l3 2', details: 'M4 5h16v14H4zM14.5 5v14', fold: 'M7 14.5l5-5 5 5', open: 'M7 9.5l5 5 5-5'
});
export type Tool = keyof typeof TOOLS;
export const ToolIcon = ({ tool }: { readonly tool: Tool }): ReactElement => <Drawing path={TOOLS[tool]} name="ws-neural-glyph" />;

/* How grave a thing would be, as a filled shape: another for each step, so that they are told apart without their hue. One that nobody rated is an empty ring. */
const DIAMOND = 'M8 1.5 14.5 8 8 14.5 1.5 8z', TRIANGLE = 'M8 2 14.5 13.5h-13z', DISC = 'M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11z', SMALL = 'M8 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6z';
const GRAVE: Readonly<Record<Gravity, string>> = Object.freeze({ critical: DIAMOND, serious: TRIANGLE, high: TRIANGLE, warning: DISC, moderate: DISC, medium: DISC, low: SMALL, none: DISC });
export const GraveIcon = ({ grave }: { readonly grave: Gravity }): ReactElement =>
  <svg className="ws-sev-icon" data-severity={grave} viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d={GRAVE[grave]} /></svg>;

/* What became of a record between two moments: a plus, a pencil, a minus, an even line, an empty ring. */
const SIGNS: Readonly<Record<Change, string>> = Object.freeze({ began: 'M8 3v10M3 8h10', changed: 'M3 13l.8-3.2L11 2.6 13.4 5l-7.2 7.2zM9.4 4.2l2.4 2.4', ended: 'M3 8h10', same: 'M4 6h8M4 10h8', untold: 'M8 3.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9z' });
export const ChangeSign = ({ change }: { readonly change: Change }): ReactElement =>
  <svg className="ws-neural-sign" data-change={change} viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d={SIGNS[change]} /></svg>;

/* ---- Controls ---- */

/* A button that is a drawing: its name is said to a screen reader, and shown to a pointer that rests on it. */
export function IconButton({ tool, name, onPress, isOff = false, isPressed, controls, expands, buttonRef }: {
  readonly tool: Tool; readonly name: string; readonly onPress: () => void;
  /* Off, and still there: what had the focus keeps it. */
  readonly isOff?: boolean; readonly isPressed?: boolean; readonly controls?: string; readonly expands?: boolean; readonly buttonRef?: RefObject<HTMLButtonElement | null>;
}): ReactElement {
  return (
    <button ref={buttonRef} type="button" className="ws-neural-tool" aria-label={name} title={name} aria-disabled={isOff || undefined} aria-pressed={isPressed} aria-controls={controls} aria-expanded={expands}
      onClick={() => { if (!isOff) onPress(); }}><ToolIcon tool={tool} /></button>
  );
}

export interface Option<T extends string> { readonly value: T; readonly label: string }
/* A select. In a bar its label stands before it, in the same line. */
export function Choice<T extends string>({ label, value, onChange, options, isInline = false }: {
  readonly label: string; readonly value: T; readonly onChange: (value: T) => void; readonly options: readonly Option<T>[]; readonly isInline?: boolean;
}): ReactElement {
  const id = useId();
  return (
    <div className={isInline ? 'ws-neural-choice' : 'ws-field'}>
      <label className="ws-field-label" htmlFor={id}>{label}</label>
      <select id={id} className="ws-select" value={value} onChange={event => onChange(event.target.value as T)}>
        {options.map(one => <option key={one.value} value={one.value}>{one.label}</option>)}
      </select>
    </div>
  );
}

/* One of a few, each a button that says whether it is the one. */
export function Segments<T extends string>({ name, value, options, onChange }: {
  readonly name: string; readonly value: T; readonly options: readonly (Option<T> & { readonly tool?: Tool })[]; readonly onChange: (value: T) => void;
}): ReactElement {
  return (
    <div className="ws-neural-segments" role="group" aria-label={name}>
      {options.map(one => (
        <button key={one.value} type="button" className="ws-neural-segment" aria-pressed={one.value === value} onClick={() => onChange(one.value)}>{one.tool ? <ToolIcon tool={one.tool} /> : null}<span>{one.label}</span></button>
      ))}
    </div>
  );
}

/* Asks a kind for its plural. */
const MANY = 2;
/* Each kind of record, shown or not, with how many the other filters let through: a kind hidden keeps its count. */
export function KindToggles<K extends string>({ kinds, isShown, label, count, onToggle }: {
  readonly kinds: readonly K[]; readonly isShown: (kind: K) => boolean; readonly label: (kind: K, count: number) => string; readonly count: (kind: K) => number; readonly onToggle: (kind: K) => void;
}): ReactElement {
  const id = useId();
  return (
    <div className="ws-field ws-neural-kinds">
      <span className="ws-field-label" id={id}>Show</span>
      <div className="ws-toggles" role="group" aria-labelledby={id}>
        {kinds.map(kind => <button key={kind} type="button" className="ws-toggle" aria-pressed={isShown(kind)} onClick={() => onToggle(kind)}>{label(kind, MANY)} <b>{count(kind)}</b></button>)}
      </div>
    </div>
  );
}

/*
 * A panel that opens over the page from its button. Escape closes it and gives the focus back, and so does the button;
 * a press elsewhere and the focus going on past it close it too. It is a disclosure and no dialog: the page goes on.
 */
export function Panel({ name, face, isOn = false, children }: { readonly name: string; readonly face: ReactNode; readonly isOn?: boolean; readonly children: ReactNode }): ReactElement {
  const id = useId();
  const box = useRef<HTMLDivElement>(null), button = useRef<HTMLButtonElement>(null);
  const [isOpen, setOpen] = useState(false);
  const close = useCallback((): void => { setOpen(false); button.current?.focus(); }, []);
  useEffect(() => {
    if (!isOpen) return undefined;
    const outside = (event: PointerEvent): void => { if (!box.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener('pointerdown', outside);
    return () => document.removeEventListener('pointerdown', outside);
  }, [isOpen]);
  return (
    <div ref={box} className="ws-neural-panel" onKeyDown={event => { if (event.key === 'Escape' && isOpen) { event.stopPropagation(); close(); } }}
      onBlur={event => { if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget)) setOpen(false); }}>
      <button ref={button} type="button" className="ws-neural-button" aria-expanded={isOpen} aria-controls={id} data-on={isOn ? 'true' : undefined} onClick={() => setOpen(now => !now)}>{face}</button>
      <div id={id} className="ws-neural-popover" role="group" aria-label={name} hidden={!isOpen}>{children}</div>
    </div>
  );
}

/* Whether the window is of a kind now, and from now on. */
export function useMedia(query: string): boolean {
  const [is, setIs] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const media = window.matchMedia(query), heard = (): void => setIs(media.matches);
    heard();
    media.addEventListener('change', heard);
    return () => media.removeEventListener('change', heard);
  }, [query]);
  return is;
}
