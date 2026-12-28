/*
 * The workspace's Integrations and Assets pages, drawn inside the workspace
 * shell (apps/web/src/account/WorkspaceShell.tsx) once the contract says
 * their capability is available. What each state means is
 * assets-model.ts's; this draws it.
 *
 * Every answer the service can give is shown as what it is: still reading,
 * could not be read, refused in the server's own words, empty, or the
 * connections and repositories it listed. Nothing the service sends is ever
 * parsed as markup. Outcomes -- of the installation flow, of verifying,
 * disconnecting, selecting -- are said once in a live region and stay on
 * the page until the next one.
 */
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { AtTitle } from '../../components/controls.tsx';
import {
  ACCOUNT_LIMIT, INTEGRATIONS_PAGE, NO_ANSWER, OVERVIEW_PATH, SIGNED_OUT, START_PATH, accountKindLabel, canAct, connectionLook, connectionPath, failureText,
  groupByConnection, isNothingHere, noToggleText, outcomeOf, presenceLabel, proofText, readOverview, readStart, readVerified, reasonText, selectionLabel, stateLabel,
  stateSentence, toggleOf, togglePath
} from './assets-model.ts';
import type { Answer, Connection, Glyph, Look, Overview, Repository, Tone } from './assets-model.ts';

/* What a page needs of the shell: the server, and the account flow when the server refuses the session. */
export interface PageDeps {
  readonly api: (method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown) => Promise<Answer>;
  readonly reauthenticate: () => void;
}

/* A link to another page of the workspace, drawn by the shell; `name` when what it shows does not say all of it, starting with the text there is. `className` where it is no underlined word. */
export type PageLinkOf = (to: string, text: ReactNode, name?: string, className?: string) => ReactElement;

export type Send = (method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown) => Promise<Answer | null>;

const OK_FROM = 200;
const OK_BELOW = 300;
export const succeeded = (answer: Answer): boolean => answer.status >= OK_FROM && answer.status < OK_BELOW;

/*
 * One request, answered or null when no answer came back. A refused session
 * hands the page back to the account flow -- once, until an answer is not a
 * refusal -- and is still returned, so the page says the server's words.
 */
export function useSend(deps: PageDeps): Send {
  const asked = useRef(false);
  return useCallback(async (method, path, body) => {
    let answer: Answer;
    try { answer = await deps.api(method, path, body); } catch { return null; }
    if (answer.status !== SIGNED_OUT) asked.current = false;
    else if (!asked.current) { asked.current = true; deps.reauthenticate(); }
    return answer;
  }, [deps]);
}

/*
 * Reads one after the other: the service reads what still stands of a workspace one at a time, and refuses who waits long
 * for it. What the owner does waits for none. Once the page is left, what waits for its turn is not asked for any more.
 */
export function useInTurn(send: Send): Send {
  const last = useRef<Promise<unknown>>(Promise.resolve());
  const isLeft = useRef(false);
  useEffect(() => { isLeft.current = false; return () => { isLeft.current = true; }; }, []);
  return useCallback((method, path, body) => {
    if (method !== 'GET') return send(method, path, body);
    const before = last.current;
    const answer = (async () => { await before; return isLeft.current ? null : send(method, path, body); })();
    last.current = answer;
    return answer;
  }, [send]);
}

export type Loaded<T> =
  | { readonly kind: 'loading' }
  | { readonly kind: 'ready'; readonly value: T }
  /* `isGone` where the answer took away what was shown before it. */
  | { readonly kind: 'failed'; readonly said: string; readonly isGone?: boolean };

/* An answer read into a value, or why it could not be. */
export function loaded<T>(answer: Answer | null, read: (body: unknown) => T | null, unreadable: string): Loaded<T> {
  if (!answer) return { kind: 'failed', said: NO_ANSWER };
  if (!succeeded(answer)) return { kind: 'failed', said: failureText(answer) };
  const value = read(answer.body);
  return value === null ? { kind: 'failed', said: unreadable } : { kind: 'ready', value };
}

/*
 * What is shown once it was read again. A read that failed takes nothing from it: `now` itself is given back. One
 * answered that there is nothing here for the reader any more takes all of it away, and is said in its place.
 */
export function afterAgain<T>(now: Loaded<T>, next: Loaded<T>, answer: Answer | null): Loaded<T> {
  if (next.kind !== 'failed' || now.kind !== 'ready') return next;
  return isNothingHere(answer) ? { ...next, said: `${next.said} What was shown before is not kept here.`, isGone: true } : now;
}

/* Whether the page is in view, so that nothing is asked for one that is not. */
export function useVisible(): boolean {
  const [visible, setVisible] = useState(() => document.visibilityState === 'visible');
  useEffect(() => {
    const changed = (): void => setVisible(document.visibilityState === 'visible');
    document.addEventListener('visibilitychange', changed);
    return () => document.removeEventListener('visibilitychange', changed);
  }, []);
  return visible;
}

/* A page seen again this long after its read is read again on its own; until then, only when asked. */
const REVISIT_MS = 300_000;
/* A read kept with when it was made. One made again that fails is said beside what is shown. */
export interface Held<T> {
  readonly read: Loaded<T>;
  /* When the value shown was read; null until one was. */
  readonly at: string | null;
  /* Why the last read again failed, while an earlier value is still shown. */
  readonly failed: string | null;
  readonly busy: boolean;
}
const UNREAD: Held<never> = Object.freeze({ read: Object.freeze({ kind: 'loading' as const }), at: null, failed: null, busy: true });
/* What a read's answer makes of what is held. */
export function heldNext<T>(now: Held<T>, next: Loaded<T>, answer: Answer | null): Held<T> {
  const read = afterAgain(now.read, next, answer);
  if (next.kind === 'failed' && read === now.read) return { ...now, failed: next.said, busy: false };
  return { read, at: read.kind === 'ready' ? new Date().toISOString() : null, failed: null, busy: false };
}
/* What is held while it is read again: what is shown stays, and so does why nothing could be, with the button that was pressed. */
export const heldBusy = <T,>(now: Held<T> | undefined): Held<T> => (now && now.read.kind !== 'loading' ? { ...now, busy: true } : UNREAD);

/* Asks again when the reader comes back to the page long after what it shows was read; and, when that fails, not at each return since. */
export function useReturn({ at, busy }: Pick<Held<unknown>, 'at' | 'busy'>, again: () => void): void {
  const tried = useRef(0);
  useEffect(() => {
    const seen = (): void => {
      if (document.visibilityState !== 'visible' || busy || !at || Date.now() - Math.max(Date.parse(at), tried.current) <= REVISIT_MS) return;
      tried.current = Date.now();
      again();
    };
    document.addEventListener('visibilitychange', seen);
    return () => document.removeEventListener('visibilitychange', seen);
  }, [at, busy, again]);
}

/*
 * A list and the record opened from it, kept in the address without adding to history. On a narrow screen the record
 * takes the list's place, so opening it there is a step of its own, marked as ours: the system's Back returns to the
 * list, and closing the record goes back over the same step, or the next Back would show the list twice. A record the
 * address named has no such step, and closing it rewrites the address. `recordIn` and `beside` are constant.
 */
let landing: (() => void) | null = null;
/* Whether a Back the shell hears of is a record's own way back, which is not a move to another page: the page stays as it is drawn. Told once. */
export function ownWayBack(): boolean {
  const land = landing;
  landing = null;
  land?.();
  return land !== null;
}
/* Goes back over a step that a page made for itself: `land` is told once the address is the one of before. */
export function goBackHere(land: () => void): void {
  landing = land;
  window.history.back();
}
export function useRecordAddress(search: string, record: string | null, recordIn: (search: string) => string | null, beside: () => boolean): void {
  const [landed, setLanded] = useState(0);
  useEffect(() => () => { landing = null; }, []);
  /* Read again on landing: what was chosen on the way is written over the list's address, not the record's. */
  useEffect(() => {
    if (landing || search === window.location.search) return;
    const before = recordIn(window.location.search);
    const state = window.history.state as { readonly opened?: boolean } | null;
    if (before && !record && state?.opened) {
      landing = () => { setLanded(count => count + 1); };
      window.history.back();
      return;
    }
    const address = `${window.location.pathname}${search}${window.location.hash}`;
    /* Safari refuses an address changed a hundred times in a short while, as a held key can. The address then waits for the next change; the page goes on. */
    try {
      if (!before && record && !beside()) window.history.pushState({ opened: true }, '', address);
      else window.history.replaceState(state, '', address);
    } catch { /* As said above. */ }
  }, [search, record, landed, recordIn, beside]);
}

/*
 * One address read when the page opens, or once there is one, and when asked again. `take` is constant. A page that shows more than it reads all of it on a return (useReturn).
 *
 * One read is under way at a time. Asked again meanwhile, or for another address, it reads once more after that, of what is wanted by then, and never of what
 * was wanted in between. An answer to the address that is still wanted is shown when it comes: a page asked again more often than it is answered shows what it has.
 */
export function useHeld<T>(send: Send, path: string | null, take: (answer: Answer | null) => Loaded<T>): Held<T> & { readonly again: () => void } {
  const [held, setHeld] = useState<Held<T>>(UNREAD);
  const [asked, setAsked] = useState(0);
  const again = useCallback(() => { setHeld(heldBusy); setAsked(n => n + 1); }, []);
  const wanted = useRef<{ readonly path: string | null }>({ path: null });
  const isReading = useRef(false);
  useEffect(() => () => { wanted.current = { path: null }; }, []);
  useEffect(() => {
    wanted.current = { path };
    if (isReading.current) return;
    const readOn = async (mine: { readonly path: string | null }): Promise<void> => {
      isReading.current = mine.path !== null;
      if (mine.path === null) return;
      const answer = await send('GET', mine.path);
      const next = take(answer);
      const now = wanted.current;
      if (now.path === mine.path) setHeld(before => ({ ...heldNext(before, next, answer), busy: now !== mine }));
      if (now === mine) isReading.current = false;
      else await readOn(now);
    };
    void readOn(wanted.current);
  }, [send, path, take, asked]);
  return { ...held, again };
}

/* When what is shown was read, the way to read it again, and why a read again failed: the button keeps focus throughout. With `isAtTitle` it stands where the first page has it, and the failure stays where it is told. */
export function Freshness({ held, again, what, isAtTitle = false }: {
  readonly held: Pick<Held<unknown>, 'at' | 'failed' | 'busy'>; readonly again: () => void; readonly what: string; readonly isAtTitle?: boolean;
}): ReactElement {
  const line = (
    <div className="ws-fresh">
      <p className="ws-row-meta" role="status">{held.busy ? 'Refreshing…' : <>Last updated {held.at ? <When at={held.at} /> : null}</>}</p>
      <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label={`Refresh ${what}`} aria-disabled={held.busy || undefined}
        onClick={() => { if (!held.busy) again(); }}>Refresh</button>
    </div>
  );
  return (
    <>
      {isAtTitle ? <AtTitle>{line}</AtTitle> : line}
      {held.failed ? <Callout tone="serious" alert><p className="ws-text">Refresh failed. {held.failed} What is shown is as last updated.</p></Callout> : null}
    </>
  );
}

/* What goes from the page without the reader's doing: when focus was in it, `to` says where it goes on, before it falls to the document. */
export function LeavesFocus({ to, children }: { readonly to: () => void; readonly children: ReactNode }): ReactElement {
  const box = useRef<HTMLDivElement>(null);
  const goOn = useRef(to);
  useEffect(() => { goOn.current = to; });
  useLayoutEffect(() => {
    const held = box.current;
    return () => { if (held?.contains(document.activeElement)) goOn.current(); };
  }, []);
  return <div ref={box} className="ws-contents">{children}</div>;
}

/*
 * The overview, read when the page opens and again on reload; what is shown stays until the next answer replaces it.
 * With `keep` it also stays when that answer is a failure: for a page that asks again by itself, beside reads that say so.
 */
export function useOverview(send: Send, keep = false): { readonly standing: Loaded<Overview>; readonly reload: () => void } {
  const [standing, setStanding] = useState<Loaded<Overview>>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    void (async () => {
      const answer = await send('GET', OVERVIEW_PATH);
      const next = loaded(answer, readOverview, 'The answer about connected assets could not be read, so nothing is shown.');
      if (live) setStanding(now => (keep ? afterAgain(now, next, answer) : next));
    })();
    return () => { live = false; };
  }, [send, attempt, keep]);
  const reload = useCallback(() => setAttempt(n => n + 1), []);
  return { standing, reload };
}

/* An instant in the reader's own time; to the second where one minute can hold several that differ. */
export function formatInstant(value: string, isExact = false): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: isExact ? 'medium' : 'short' });
}

export function When({ at, isExact = false }: { readonly at: string; readonly isExact?: boolean }): ReactElement {
  return <time dateTime={at}>{formatInstant(at, isExact)}</time>;
}

/* The same in a row of a table: the day, its hour unless the day is enough, and its year where that is not this one. */
export function WhenShort({ at, isDay = false }: { readonly at: string; readonly isDay?: boolean }): ReactElement {
  const date = new Date(at);
  const said = Number.isNaN(date.getTime()) ? at : date.toLocaleString(undefined, {
    month: 'short', day: 'numeric', ...(date.getFullYear() === new Date().getFullYear() ? {} : { year: 'numeric' }), ...(isDay ? {} : { hour: 'numeric', minute: '2-digit' })
  });
  return <time dateTime={at} title={formatInstant(at)}>{said}</time>;
}

export function Fact({ label, children }: { readonly label: string; readonly children: ReactNode }): ReactElement {
  return (
    <div className="ws-fact">
      <dt className="ws-fact-label">{label}</dt>
      <dd className="ws-fact-value">{children}</dd>
    </div>
  );
}

/* A fact in a grid of facts, and what it is out of or since when, if that is not already in its label. */
export function Stat({ label, detail, children }: { readonly label: string; readonly detail?: ReactNode; readonly children: ReactNode }): ReactElement {
  return <div className="ws-stat"><dt>{label}</dt><dd>{children}</dd>{detail ? <dd className="ws-stat-detail">{detail}</dd> : null}</div>;
}

/*
 * An outcome, said once to a screen reader and kept in view until the next. The region is there before anything is said
 * in it. What is shown is keyed by what it says, so a new outcome is drawn anew and seen to replace the last.
 */
export function Outcome({ said }: { readonly said: string }): ReactElement {
  return (
    <>
      <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
      {said ? <p className="ws-notice" key={said}>{said}</p> : null}
    </>
  );
}

/*
 * Whether the reader allows motion: neither the product's own switch nor the system asks for less. Asked each time it
 * is used, so a change of either is followed at once.
 */
export function motionAllowed(): boolean {
  return document.documentElement.dataset.motion !== 'off' && !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/* Reading goes on at a heading of the page, once what was pressed for it is drawn: brought into view, and focused so that it is said. */
export function goTo(id: string): void {
  window.requestAnimationFrame(() => {
    const heading = document.getElementById(id);
    heading?.scrollIntoView({ block: 'start', behavior: motionAllowed() ? 'smooth' : 'auto' });
    heading?.focus({ preventScroll: true });
  });
}

/* ---- The status language: a word in ink, a glyph in its tone ----------------- */

/* Each glyph on a 16-unit square, stroked, so two states differ by shape as well as by tone. */
const GLYPHS: Readonly<Record<Glyph, string>> = Object.freeze({
  check: 'M3 8.5 6.5 12 13 4.5',
  cross: 'M4 4l8 8M12 4l-8 8',
  dash: 'M4 8h8',
  ring: 'M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11z',
  alert: 'M8 2 14.5 13.5h-13zM8 6.5v3M8 11.5h.01',
  stop: 'M5.5 2h5L14 5.5v5L10.5 14h-5L2 10.5v-5z',
  dot: 'M8 6a2 2 0 1 0 0 4 2 2 0 1 0 0-4z',
  clock: 'M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM8 5.2V8l2 1.4',
  key: 'M5 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM8 8h6.5v3M11.5 8v2.5'
});

/* A glyph in its tone; never read, because the word beside it says the same. */
export function ToneIcon({ glyph }: { readonly glyph: Glyph }): ReactElement {
  return <svg className="ws-tone-icon" viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d={GLYPHS[glyph]} /></svg>;
}

/* A state in a chip: its glyph, its word, an edge and a wash in its tone. `live` marks a state that is still changing. */
export function StatusChip({ look, live = false, children }: { readonly look: Look; readonly live?: boolean; readonly children: ReactNode }): ReactElement {
  return <span className="ws-chip" data-tone={look.tone} data-severity={look.severity} data-live={live ? 'true' : undefined}><ToneIcon glyph={look.glyph} />{children}</span>;
}

/* A state inline, without a chip: its glyph in its tone, its word in ink. */
export function StatusMark({ look, children }: { readonly look: Look; readonly children: ReactNode }): ReactElement {
  return <span className="ws-sev" data-tone={look.tone} data-severity={look.severity}><ToneIcon glyph={look.glyph} />{children}</span>;
}

/*
 * How much of a whole a part is, drawn under its numbers and hidden from a screen reader: the numbers beside it say the
 * same. Not drawn when there is no whole (ratio null).
 */
export function Meter({ ratio }: { readonly ratio: number | null }): ReactElement | null {
  if (ratio === null) return null;
  return <span className="ws-meter" aria-hidden="true"><span className="ws-meter-fill" style={{ transform: `scaleX(${ratio})` }} /></span>;
}

const CALLOUT_GLYPHS: Readonly<Record<Tone, Glyph>> = Object.freeze({
  critical: 'cross', serious: 'alert', warning: 'alert', good: 'check', info: 'dot', pending: 'ring', neutral: 'dash'
});

/* Something to act on, edged in its tone, with its glyph; an alert only where the page interrupts the reader today. */
export function Callout({ tone, alert = false, children }: { readonly tone: Tone; readonly alert?: boolean; readonly children: ReactNode }): ReactElement {
  return (
    <div className="ws-notice" data-tone={tone} role={alert ? 'alert' : undefined}>
      <ToneIcon glyph={CALLOUT_GLYPHS[tone]} />
      <div className="ws-notice-body">{children}</div>
    </div>
  );
}

/* A connection's state: good only while verified with a proof that still stands. */
function ConnectionChip({ connection }: { readonly connection: Connection }): ReactElement {
  return <StatusChip look={connectionLook(connection)}>{stateLabel(connection.state)}</StatusChip>;
}

/* Selected is a fact, not a verdict on the repository. */
const SELECTED_LOOK: Look = Object.freeze({ tone: 'neutral', glyph: 'check' });

/* Why a connection is where it is, unless the reason only repeats its state. */
const reasonOf = (connection: Connection): string | null => (connection.reason === connection.state ? null : reasonText(connection.reason));

export function Reading({ what }: { readonly what: string }): ReactElement {
  return <p className="ws-text ws-status" role="status">{what}</p>;
}

/* `busy` while it is tried again where it stands, so the button pressed keeps its focus. `takesFocus` where it stands instead of what was shown: the focus that went with that goes on here. */
export function Failed({ said, retry, busy = false, takesFocus = false }: { readonly said: string; readonly retry: () => void; readonly busy?: boolean; readonly takesFocus?: boolean }): ReactElement {
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => { if (takesFocus && document.activeElement === document.body) button.current?.focus(); }, [takesFocus]);
  return (
    <Callout tone="critical" alert>
      <p className="ws-text">{said}</p>
      <div className="ws-actions">
        <button ref={button} type="button" className="ws-btn ws-btn-secondary" aria-disabled={busy || undefined} onClick={() => { if (!busy) retry(); }}>{busy ? 'Trying again…' : 'Try again'}</button>
      </div>
    </Callout>
  );
}

/* A question before something that cannot be undone here: the browser's own modal dialog, focus on the safe answer, and back where it came from. */
export function ConfirmDialog({ open, title, children, confirm, busy, incomplete = false, onConfirm, onCancel }: {
  readonly open: boolean; readonly title: string; readonly children: ReactNode; readonly confirm: string; readonly busy: boolean;
  /* Something asked for in the dialog is still missing: it can be left, and not confirmed. */
  readonly incomplete?: boolean;
  readonly onConfirm: () => void; readonly onCancel: () => void;
}): ReactElement {
  const dialog = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const from = useRef<Element | null>(null);
  /* A page may have more than one, each named by its own title. */
  const [name, body] = [useId(), useId()];
  useEffect(() => {
    const node = dialog.current;
    if (!node) return;
    if (open && !node.open) {
      from.current = document.activeElement;
      node.showModal();
      cancel.current?.focus();
    } else if (!open && node.open) {
      node.close();
      if (from.current instanceof HTMLElement && from.current.isConnected) from.current.focus();
    }
  }, [open]);
  return (
    <dialog ref={dialog} className="ws-dialog" aria-labelledby={name} aria-describedby={body}
      onCancel={event => { event.preventDefault(); if (!busy) onCancel(); }}>
      <h2 className="ws-card-title" id={name}>{title}</h2>
      <div className="ws-dialog-body" id={body}>{children}</div>
      <div className="ws-actions">
        <button ref={cancel} type="button" className="ws-btn ws-btn-secondary" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="button" className="ws-btn ws-btn-primary" onClick={onConfirm} disabled={busy || incomplete}>{busy ? `${confirm}…` : confirm}</button>
      </div>
    </dialog>
  );
}

/* ---- Integrations ----------------------------------------------------------- */

type Action = 'verify' | 'disconnect';

function ConnectionItem({ connection, working, error, onVerify, onDisconnect }: {
  readonly connection: Connection; readonly working: Action | null; readonly error: string | null;
  readonly onVerify: () => void; readonly onDisconnect: () => void;
}): ReactElement {
  const reason = reasonOf(connection);
  const stale = connection.state === 'verified' && !connection.proofFresh ? proofText(connection) : null;
  const titleId = `wsConnection-${connection.connectionId}`;
  return (
    <li className="ws-row">
      <div className="ws-row-main">
        <div className="ws-block-head">
          <h3 className="ws-subtitle" id={titleId}>{connection.accountLogin}</h3>
          <ConnectionChip connection={connection} />
        </div>
        <p className="ws-row-meta">
          {accountKindLabel(connection.accountKind)}<span aria-hidden="true"> · </span>{selectionLabel(connection.repositorySelection)}
          <span aria-hidden="true"> · </span>installation <span className="ws-mono">{connection.installationId}</span>
          <span aria-hidden="true"> · </span>{connection.verifiedAt ? <>verified <When at={connection.verifiedAt} /></> : 'never verified'}
        </p>
        <p className="ws-row-meta">{stateSentence(connection.state)}{reason ? ` ${reason}` : ''}</p>
        {stale ? <Callout tone="serious">{stale}</Callout> : null}
        {error ? <Callout tone="critical" alert>{error}</Callout> : null}
      </div>
      {canAct(connection) ? (
        <div className="ws-cell-action">
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" disabled={working !== null}
            aria-label={`Verify again, ${connection.accountLogin}`} onClick={onVerify}>{working === 'verify' ? 'Verifying…' : 'Verify again'}</button>
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" disabled={working !== null}
            aria-label={`Disconnect, ${connection.accountLogin}`} onClick={onDisconnect}>Disconnect</button>
        </div>
      ) : null}
    </li>
  );
}

export function IntegrationsPage({ deps }: { readonly deps: PageDeps }): ReactElement {
  const send = useSend(deps);
  const { standing, reload } = useOverview(send);
  const [said, say] = useState('');
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [working, setWorking] = useState<{ readonly id: string; readonly action: Action } | null>(null);
  const [errors, setErrors] = useState<Readonly<Record<string, string>>>({});
  const [asking, setAsking] = useState<Connection | null>(null);

  /* The installation flow's outcome, from the address it came back to: said once, then taken out of the address. */
  useEffect(() => {
    const outcome = outcomeOf(window.location.pathname, window.location.search, window.location.hash);
    if (!outcome) return;
    window.history.replaceState(window.history.state, '', outcome.address);
    say(outcome.said);
  }, []);

  const failed = (id: string, text: string | null): void => setErrors(now => {
    const { [id]: _gone, ...rest } = now;
    return text ? { ...rest, [id]: text } : rest;
  });

  const connect = async (): Promise<void> => {
    setStarting(true);
    setStartError(null);
    const answer = await send('POST', START_PATH);
    const location = answer && succeeded(answer) ? readStart(answer.body) : null;
    /* GitHub takes the page from here; the button stays busy until it does. */
    if (location) { window.location.assign(location); return; }
    setStarting(false);
    if (!answer) setStartError(NO_ANSWER);
    else setStartError(succeeded(answer) ? 'The service did not say where to continue in GitHub, so nothing was started.' : failureText(answer));
  };

  const verify = async (connection: Connection): Promise<void> => {
    setWorking({ id: connection.connectionId, action: 'verify' });
    failed(connection.connectionId, null);
    const answer = await send('POST', connectionPath(connection.connectionId, 'verify'));
    setWorking(null);
    reload();
    const verified = answer && succeeded(answer) ? readVerified(answer.body) : null;
    if (verified) {
      const reason = reasonText(verified.reason);
      say(`GitHub was asked again about ${connection.accountLogin}: ${stateLabel(verified.state).toLowerCase()}.${reason ? ` ${reason}` : ''}`);
      return;
    }
    if (!answer) { failed(connection.connectionId, NO_ANSWER); return; }
    failed(connection.connectionId, succeeded(answer) ? 'The answer could not be read. The connection below is as the service now lists it.' : failureText(answer));
  };

  const disconnect = async (): Promise<void> => {
    if (!asking) return;
    const connection = asking;
    setWorking({ id: connection.connectionId, action: 'disconnect' });
    failed(connection.connectionId, null);
    const answer = await send('POST', connectionPath(connection.connectionId, 'disconnect'));
    setWorking(null);
    setAsking(null);
    reload();
    if (answer && succeeded(answer)) {
      say(`${connection.accountLogin} is disconnected here. The GitHub App stays installed on that account until it is removed in GitHub's settings for it.`);
      return;
    }
    failed(connection.connectionId, answer ? failureText(answer) : NO_ANSWER);
  };

  const overview = standing.kind === 'ready' ? standing.value : null;
  const connectLabel = overview?.connections.some(canAct) ? 'Connect another account' : 'Connect GitHub';
  return (
    <>
      <Outcome said={said} />
      <div className="ws-sections">
        <section className="ws-section" aria-labelledby="wsConnectTitle">
          <div className="ws-section-head">
            <h2 className="ws-section-title" id="wsConnectTitle">GitHub</h2>
            <p className="ws-section-text">Read-only access to the repositories you choose, through a GitHub App installed on your account.</p>
          </div>
          <div className="ws-section-body">
            <dl className="ws-facts">
              <Fact label="App">{overview?.provider.app ? <span className="ws-mono">{overview.provider.app}</span> : 'Not named yet'}</Fact>
              <Fact label="Access">Contents and metadata, read only</Fact>
              <Fact label="Repositories">Only those chosen for the installation</Fact>
            </dl>
            <p className="ws-text">{ACCOUNT_LIMIT}</p>
            <p className="ws-text ws-muted">An installation granted more than that, or every repository of the account, is held until it is narrowed in GitHub and verified again.</p>
            <div className="ws-actions">
              <button type="button" className="ws-btn ws-btn-primary" onClick={() => { void connect(); }} disabled={starting}>
                {starting ? 'Opening GitHub…' : connectLabel}
              </button>
            </div>
            {startError ? <Callout tone="critical" alert>{startError}</Callout> : null}
          </div>
        </section>
        <section className="ws-section" aria-labelledby="wsConnectionsTitle">
          <div className="ws-section-head">
            <h2 className="ws-section-title" id="wsConnectionsTitle">Connections</h2>
            <p className="ws-section-text">Installations this workspace can read. A verification stands for a day; GitHub&apos;s events can only narrow it.</p>
          </div>
          <div className="ws-section-body">
            {standing.kind === 'loading' ? <Reading what="Reading this workspace's connections…" /> : null}
            {standing.kind === 'failed' ? <Failed said={standing.said} retry={reload} /> : null}
            {overview && overview.connections.length === 0 ? <p className="ws-text ws-muted">No GitHub installation is connected to this workspace.</p> : null}
            {overview && overview.connections.length > 0 ? (
              <ul className="ws-rows">
                {overview.connections.map(connection => (
                  <ConnectionItem key={connection.connectionId} connection={connection}
                    working={working?.id === connection.connectionId ? working.action : null} error={errors[connection.connectionId] ?? null}
                    onVerify={() => { void verify(connection); }} onDisconnect={() => setAsking(connection)} />
                ))}
              </ul>
            ) : null}
          </div>
        </section>
      </div>
      <ConfirmDialog open={asking !== null} title={asking ? `Disconnect ${asking.accountLogin}?` : 'Disconnect?'} confirm="Disconnect"
        busy={working?.action === 'disconnect'} onConfirm={() => { void disconnect(); }} onCancel={() => setAsking(null)}>
        <p className="ws-text">
          This ends this workspace&apos;s access, here, to the repositories the installation on {asking?.accountLogin ?? 'that account'} covers.
          Nothing new reads them, and they can no longer be selected.
        </p>
        <p className="ws-text ws-muted">
          The GitHub App stays installed on {asking?.accountLogin ?? 'that account'}. Removing it from GitHub is done in GitHub&apos;s settings for that account.
        </p>
      </ConfirmDialog>
    </>
  );
}

/* ---- Assets ----------------------------------------------------------------- */

function RepositoryRow({ repository, connection, working, error, onToggle }: {
  readonly repository: Repository; readonly connection: Connection | null; readonly working: boolean; readonly error: string | null;
  readonly onToggle: (toggle: 'select' | 'deselect') => void;
}): ReactElement {
  const toggle = toggleOf(repository, connection);
  const why = noToggleText(repository, connection);
  const [verb, busy] = toggle === 'select' ? ['Select', 'Selecting…'] : ['Deselect', 'Deselecting…'];
  return (
    <tr>
      <td>
        <div className="ws-cell-stack">
          <p className="ws-row-title ws-mono">{repository.fullName}</p>
          <p className="ws-row-meta">
            {repository.private ? 'Private' : 'Public'}
            <span aria-hidden="true"> · </span>default branch <span className="ws-mono">{repository.defaultBranch || 'not named'}</span>
            <span aria-hidden="true"> · </span>{presenceLabel(repository.presence)}
          </p>
          {why ? <p className="ws-row-meta">{why}</p> : null}
          {error ? <Callout tone="critical" alert>{error}</Callout> : null}
        </div>
      </td>
      <td className="ws-cell-end">
        <div className="ws-cell-action">
          {repository.selected ? <StatusChip look={SELECTED_LOOK}>Selected</StatusChip> : <span className="ws-state">Not selected</span>}
          {toggle ? (
            <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" disabled={working} aria-label={`${verb} ${repository.fullName}`}
              onClick={() => onToggle(toggle)}>
              {working ? busy : verb}
            </button>
          ) : null}
        </div>
      </td>
    </tr>
  );
}

const counted = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;

export function AssetsPage({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const { standing, reload } = useOverview(send);
  const [said, say] = useState('');
  const [working, setWorking] = useState<string | null>(null);
  const [errors, setErrors] = useState<Readonly<Record<string, string>>>({});

  const toggle = async (repository: Repository, which: 'select' | 'deselect'): Promise<void> => {
    setWorking(repository.assetId);
    setErrors(({ [repository.assetId]: _gone, ...rest }) => rest);
    const answer = await send('POST', togglePath(repository.assetId, which));
    setWorking(null);
    reload();
    if (answer && succeeded(answer)) {
      say(which === 'select' ? `${repository.fullName} is selected.` : `${repository.fullName} is no longer selected.`);
      return;
    }
    const text = answer ? failureText(answer) : NO_ANSWER;
    setErrors(now => ({ ...now, [repository.assetId]: text }));
  };

  if (standing.kind === 'loading') return <><Outcome said={said} /><Reading what="Reading this workspace's repositories…" /></>;
  if (standing.kind === 'failed') return <><Outcome said={said} /><Failed said={standing.said} retry={reload} /></>;
  const groups = groupByConnection(standing.value);
  if (groups.length === 0) {
    return (
      <section className="ws-block" aria-labelledby="wsAssetsEmpty">
        <h2 className="ws-section-title" id="wsAssetsEmpty">No repositories</h2>
        <p className="ws-text ws-muted">No GitHub installation is connected to this workspace, so it has no repositories.</p>
        {link(INTEGRATIONS_PAGE, 'Connect GitHub in Integrations')}
      </section>
    );
  }
  const listed = groups.flatMap(group => group.repositories);
  const selected = listed.filter(repository => repository.selected).length;
  return (
    <>
      <Outcome said={said} />
      <div className="ws-toolbar">
        <p className="ws-text ws-muted">
          {counted(listed.length, 'repository', 'repositories')} from {counted(groups.length, 'connection', 'connections')}; {selected} selected.
          Code Security reads only selected repositories, and only a listed repository of a verified connection can be selected.
        </p>
        {link(INTEGRATIONS_PAGE, 'Manage connections in Integrations')}
      </div>
      {groups.map(({ connection, repositories }) => {
        const id = connection?.connectionId ?? 'unlisted';
        const stale = connection?.state === 'verified' && !connection.proofFresh ? proofText(connection) : null;
        return (
          <section className="ws-block" key={id} aria-labelledby={`wsGroup-${id}`}>
            <div className="ws-block-head">
              <h2 className="ws-section-title" id={`wsGroup-${id}`}>{connection ? connection.accountLogin : 'Connection not listed'}</h2>
              {connection ? <ConnectionChip connection={connection} /> : null}
              {connection ? (
                <p className="ws-row-meta">
                  {accountKindLabel(connection.accountKind)}<span aria-hidden="true"> · </span>installation <span className="ws-mono">{connection.installationId}</span>
                </p>
              ) : null}
            </div>
            {connection && connection.state !== 'verified' ? <p className="ws-text ws-muted">{stateSentence(connection.state)}</p> : null}
            {stale ? <Callout tone="serious">{stale}</Callout> : null}
            {repositories.length === 0
              ? <p className="ws-text ws-muted">GitHub lists no repositories for this installation.</p>
              : (
                <table className="ws-table">
                  <caption className="ws-sr">Repositories of {connection ? connection.accountLogin : 'an unlisted connection'}</caption>
                  <thead><tr><th scope="col">Repository</th><th scope="col" className="ws-cell-end">Code Security</th></tr></thead>
                  <tbody>
                    {repositories.map(repository => (
                      <RepositoryRow key={repository.assetId} repository={repository} connection={connection} working={working === repository.assetId}
                        error={errors[repository.assetId] ?? null} onToggle={which => { void toggle(repository, which); }} />
                    ))}
                  </tbody>
                </table>
              )}
          </section>
        );
      })}
    </>
  );
}
