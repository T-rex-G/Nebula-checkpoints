/*
 * What pages choose and explain with (NX-9), once each: a panel that opens from its button, what a figure means, a list
 * to choose from, a few choices side by side, and a sheet over the page. Each is made of what the browser has for it,
 * so that Escape, a press beside it and the way back of the focus are the browser's own.
 */
import { createContext, use, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { createPortal } from 'react-dom';

/* The place at the end of the page's title that the shell keeps for what the whole page can do; null until it is there. */
export const TitleEnd = createContext<HTMLElement | null>(null);
export function AtTitle({ children }: { readonly children: ReactNode }): ReactElement | null {
  const place = use(TitleEnd);
  return place && <>{createPortal(children, place)}</>;
}

/* Whether the page is as the media query says, and again when it changes. */
export function useMedia(query: string): boolean {
  const [isSo, setIsSo] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const media = window.matchMedia(query);
    const changed = (): void => setIsSo(media.matches);
    changed();
    media.addEventListener('change', changed);
    return () => media.removeEventListener('change', changed);
  }, [query]);
  return isSo;
}

/* ---- A panel from a button --------------------------------------------------------------------------- */

/* The room between a panel and its button, and between it and the edge of the window. */
const APART = 6;
const EDGE = 8;
/* Under its button, or over it where there is no room below, and always inside the window. */
function place(button: HTMLElement, panel: HTMLElement, isAtEnd: boolean): void {
  const from = button.getBoundingClientRect();
  const { offsetWidth: wide, offsetHeight: tall } = panel;
  const { clientWidth, clientHeight } = document.documentElement;
  const [below, above] = [from.bottom + APART, from.top - APART - tall];
  const isOver = below + tall > clientHeight - EDGE && above >= EDGE;
  panel.style.setProperty('left', `${Math.max(EDGE, Math.min(isAtEnd ? from.right - wide : from.left, clientWidth - wide - EDGE))}px`);
  panel.style.setProperty('top', `${isOver ? above : below}px`);
}

export interface PopoverProps {
  /* What the panel is called, and the button's name where its content does not say it. */
  readonly name: string; readonly button: ReactNode; readonly buttonName?: string; readonly className: string;
  /* Whether something is chosen in it, and whether it is drawn from its button's end. */
  readonly isChosen?: boolean; readonly isAtEnd?: boolean;
  readonly children: (close: () => void) => ReactNode;
}
export function Popover({ name, button, buttonName, className, isChosen = false, isAtEnd = false, children }: PopoverProps): ReactElement {
  const id = useId();
  const opener = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [isOpen, setIsOpen] = useState(false);
  useLayoutEffect(() => {
    if (!isOpen) return undefined;
    /* It stays with its button, also where that is held in view while the page moves under it. */
    const follow = (): void => { if (opener.current && panel.current) place(opener.current, panel.current, isAtEnd); };
    follow();
    panel.current?.querySelector<HTMLElement>('[data-first]')?.focus({ preventScroll: true });
    window.addEventListener('scroll', follow, { capture: true, passive: true });
    window.addEventListener('resize', follow);
    return () => { window.removeEventListener('scroll', follow, { capture: true }); window.removeEventListener('resize', follow); };
  }, [isOpen, isAtEnd]);
  return (
    <>
      <button ref={opener} type="button" className={className} popoverTarget={id} aria-label={buttonName} data-on={isChosen ? '' : undefined}>{button}</button>
      {/* Open and still without its content or its place, it is not seen: both come with the next paint. */}
      <div ref={panel} id={id} popover="auto" role="group" aria-label={name} className="ws-popover" data-placed={isOpen ? '' : undefined} onToggle={event => setIsOpen(event.newState === 'open')}>
        {isOpen ? children(() => panel.current?.hidePopover()) : null}
      </div>
    </>
  );
}

/* What a figure is and what it does not say, for whoever asks: by a press, since a hover is not everybody's. */
export function About({ of, children }: { readonly of: string; readonly children: ReactNode }): ReactElement {
  return (
    <Popover name={`About ${of}`} buttonName={`About ${of}`} className="ws-about" isAtEnd button={(
      <svg viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d="M8 2.2a5.8 5.8 0 1 0 0 11.6A5.8 5.8 0 0 0 8 2.2zM8 7.5v3.3M8 5.2v.01" /></svg>
    )}>
      {() => <div className="ws-about-text">{children}</div>}
    </Popover>
  );
}

/* ---- A list to choose from ------------------------------------------------------------------------------ */

export interface Option<T extends string> { readonly value: T; readonly label: string }
/* A list of more than this has a field that looks for words in it. */
const LONG = 8;
/*
 * One of a list, or several of it: the browser's own round and square boxes, each with its words. What is chosen is so at
 * once. `onDone` is told where one was pressed by a pointer, after which there is nothing more to choose.
 */
export function Choices<T extends string>({ name, options, chosen, isMany = false, onChoose, onDone }: {
  readonly name: string; readonly options: readonly Option<T>[]; readonly chosen: readonly T[]; readonly isMany?: boolean;
  readonly onChoose: (chosen: readonly T[]) => void; readonly onDone?: () => void;
}): ReactElement {
  const id = useId();
  const [words, setWords] = useState('');
  const shown = options.filter(one => one.label.toLowerCase().includes(words.trim().toLowerCase()));
  const isLong = options.length > LONG;
  /* Where the keyboard begins: at the field, or at what is chosen now. */
  const first = isLong ? null : chosen[0] ?? options[0]?.value;
  const isPressed = useRef(false);
  const pick = (value: T): void => {
    if (!isMany) {
      onChoose([value]);
      if (isPressed.current) onDone?.();
      return;
    }
    /* In the order of the list, however they were pressed. */
    onChoose(options.map(one => one.value).filter(one => (one === value) !== chosen.includes(one)));
  };
  return (
    /* The arrow keys choose as they move, so only a press is an end of choosing. */
    <fieldset className="ws-choices" onPointerDown={() => { isPressed.current = true; }} onKeyDown={() => { isPressed.current = false; }}>
      <legend className="ws-sr">{name}</legend>
      {isLong ? (
        <input type="search" className="ws-input ws-choices-find" data-first="" aria-label={`Find in ${name.toLowerCase()}`} placeholder="Find" value={words} onChange={event => setWords(event.target.value)} />
      ) : null}
      <div className="ws-choices-list">
        {shown.map(({ value, label }) => (
          <label key={value} className="ws-choice">
            <input type={isMany ? 'checkbox' : 'radio'} name={id} checked={chosen.includes(value)} data-first={value === first ? '' : undefined} onChange={() => pick(value)} />
            <span>{label}</span>
          </label>
        ))}
        {shown.length ? null : <p className="ws-text ws-muted">Nothing matches.</p>}
      </div>
    </fieldset>
  );
}

/* A few choices side by side, one of them always taken. */
export function Segmented<T extends string>({ name, options, chosen, onChoose, children }: {
  readonly name: string; readonly options: readonly Option<T>[]; readonly chosen: T | null; readonly onChoose: (value: T) => void;
  /* A last one that opens a panel instead. */
  readonly children?: ReactNode;
}): ReactElement {
  return (
    <div className="ws-segmented" role="group" aria-label={name}>
      {options.map(({ value, label }) => (
        <button key={value} type="button" className="ws-segmented-one" aria-pressed={chosen === value} onClick={() => onChoose(value)}>{label}</button>
      ))}
      {children}
    </div>
  );
}

/* ---- A sheet over the page ------------------------------------------------------------------------------------ */

/* The browser's modal dialog: from the foot of a phone, at the side of a wide window. The page behind it is inert, and the focus goes back to where it came from. */
export function Sheet({ isOpen, title, onClose, foot, children }: {
  readonly isOpen: boolean; readonly title: string; readonly onClose: () => void; readonly foot?: ReactNode; readonly children: ReactNode;
}): ReactElement {
  const dialog = useRef<HTMLDialogElement>(null);
  const name = useId();
  useEffect(() => {
    const node = dialog.current;
    if (isOpen && node && !node.open) node.showModal();
    if (!isOpen && node?.open) node.close();
  }, [isOpen]);
  return (
    <dialog ref={dialog} className="ws-sheet" aria-labelledby={name} onClose={onClose} onClick={event => { if (event.target === dialog.current) dialog.current.close(); }}>
      {isOpen ? (
        <div className="ws-sheet-box">
          <div className="ws-sheet-head">
            <h2 className="ws-card-title" id={name}>{title}</h2>
            <button type="button" className="ws-icon-button" aria-label="Close" onClick={() => dialog.current?.close()}>
              <svg viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d="M4 4l8 8M12 4l-8 8" /></svg>
            </button>
          </div>
          <div className="ws-sheet-body">{children}</div>
          {foot ? <div className="ws-sheet-foot">{foot}</div> : null}
        </div>
      ) : null}
    </dialog>
  );
}

/* ---- While something is read ------------------------------------------------------------------------------------- */

const LATE_MS = 300;
/* Shapes where the figures will be, of their size: not before a moment has passed, since a read is mostly faster than that and a flash says nothing. */
export function Skeleton({ what, children }: { readonly what: string; readonly children: ReactNode }): ReactElement {
  const [isLate, setIsLate] = useState(false);
  useEffect(() => {
    const timer = window.setTimeout(() => setIsLate(true), LATE_MS);
    return () => window.clearTimeout(timer);
  }, []);
  return (
    <div className="ws-waiting" data-late={isLate}>
      <p className="ws-sr" role="status">{what}</p>
      <div aria-hidden="true" className="ws-contents">{children}</div>
    </div>
  );
}
