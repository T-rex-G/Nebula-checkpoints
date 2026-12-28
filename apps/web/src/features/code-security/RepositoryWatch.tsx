/*
 * What the service scans on its own of the repository chosen, and the owner's
 * say over it (NX-7, ADR-123): when its branch moves, on a schedule, or both,
 * for ninety days at most; paused, resumed, changed, renewed or turned off
 * here. What each state means is watch-model.ts's; this draws it.
 *
 * It is off until its owner turns it on, and the page says so. A change is
 * answered with how things now stand, and that is what is said: what was
 * recorded, never what was asked for.
 */
import { useEffect, useId, useRef, useState } from 'react';
import type { ReactElement } from 'react';

import { NO_ANSWER, failureText } from '../assets/assets-model.ts';
import { Callout, Failed, Reading, StatusChip, When, formatInstant, loaded, succeeded } from '../assets/AssetPages.tsx';
import type { Loaded, Send } from '../assets/AssetPages.tsx';
import {
  SCHEDULES, deliveryText, eventOutcome, everyLabel, lookText, moveText, readBranchEvents, readWatches, sourceText, submitLabel, watchLabel, watchLook, watchPath, watchSentence
} from './watch-model.ts';
import type { BranchEvent, Schedule, WatchChange, Watches, Wish } from './watch-model.ts';

/* The moves of the branch the service took in, the latest first: read once opened, and again when `asOf` says that more has happened since. */
function BranchEvents({ assetId, asOf, send, onOpen }: {
  readonly assetId: string; readonly asOf: string; readonly send: Send; readonly onOpen: (scanId: string) => void;
}): ReactElement {
  const [wanted, setWanted] = useState(false);
  const [again, setAgain] = useState(0);
  const [events, setEvents] = useState<Loaded<readonly BranchEvent[]>>({ kind: 'loading' });
  useEffect(() => {
    if (!wanted) return undefined;
    let live = true;
    void (async () => {
      const answer = await send('GET', watchPath(assetId));
      if (live) setEvents(loaded(answer, readBranchEvents, 'What moved the branch could not be read, so none of it is shown.'));
    })();
    return () => { live = false; };
  }, [send, assetId, asOf, wanted, again]);
  return (
    <details className="ws-ids" onToggle={event => { if (event.currentTarget.open) setWanted(true); }}>
      <summary>Changes the service learned of</summary>
      {events.kind === 'loading' ? <Reading what="Reading what moved the branch…" /> : null}
      {events.kind === 'failed' ? <Failed said={events.said} retry={() => setAgain(n => n + 1)} /> : null}
      {events.kind === 'ready' && events.value.length === 0 ? <p className="ws-text ws-muted">None yet.</p> : null}
      {events.kind === 'ready' && events.value.length > 0 ? (
        <ul className="ws-rows">
          {events.value.map(({ scanId, ...event }) => (
            <li key={event.eventId} className="ws-row">
              <div className="ws-row-main">
                <p className="ws-row-title">{moveText(event)}</p>
                <p className="ws-row-meta">{sourceText(event)}, <When at={event.receivedAt} />. {eventOutcome(event)}</p>
              </div>
              {scanId ? (
                <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label={`Show its scan: ${moveText(event)}`} onClick={() => onOpen(scanId)}>Show its scan</button>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </details>
  );
}

type Action = 'save' | 'pause' | 'end';

export function RepositoryWatch({ assetId, fullName, standing, send, onChanged, onRefused, onOpen }: {
  readonly assetId: string; readonly fullName: string; readonly standing: Watches; readonly send: Send;
  /* What to say, and how everything now stands where the answer says it. */
  readonly onChanged: (said: string, now: Watches | null) => void;
  /* Not done, or not known to be: what is shown may be from before what refused it. */
  readonly onRefused: () => void; readonly onOpen: (scanId: string) => void;
}): ReactElement {
  const watch = standing.watches.find(one => one.assetId === assetId) ?? null;
  const live = watch && watch.state !== 'ended' ? watch : null;
  /* What the owner has changed in the form; the rest is as it was last approved. */
  const [edit, setEdit] = useState<Partial<Wish>>({});
  const { onPush, every } = { onPush: watch?.onPush ?? true, every: watch?.every ?? null, ...edit };
  const [busy, setBusy] = useState<Action | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [title, group, schedule] = [useId(), useId(), useId()];
  /* A button pressed keeps focus while its request is out. Turned off, its button goes, so focus goes to this heading. */
  const heading = useRef<HTMLHeadingElement>(null);
  const act = async (what: Action, method: 'POST' | 'DELETE', change?: WatchChange): Promise<void> => {
    if (busy) return;
    const sent = edit;
    setBusy(what);
    setError(null);
    const answer = await send(method, watchPath(assetId), change);
    setBusy(null);
    if (!answer || !succeeded(answer)) {
      setError(answer ? failureText(answer) : NO_ANSWER);
      onRefused();
      return;
    }
    if (what === 'end') heading.current?.focus();
    /* What was chosen while the answer was out is not part of what was saved, and stays chosen. */
    if (what === 'save') setEdit(now => (now === sent ? {} : now));
    /* Shown from the answer itself: a button read again only later could be pressed for what it no longer does. */
    const now = readWatches(answer.body);
    const one = now?.watches.find(each => each.assetId === assetId) ?? null;
    onChanged(`${fullName}: ${now ? watchSentence(one, now, formatInstant) : 'the service did not say how automatic scans now stand.'}`, now);
  };
  const label = (what: Action, rest: string): string => (busy === what ? 'Saving…' : rest);
  const paused = live?.state === 'paused';
  const looked = live ? lookText(live, standing, formatInstant) : null;
  const delivered = live ? deliveryText(live, standing, formatInstant) : null;
  return (
    <section className="ws-block" aria-labelledby={title}>
      <div className="ws-block-head">
        <h2 className="ws-section-title" id={title} ref={heading} tabIndex={-1}>Continuous monitoring</h2>
        <StatusChip look={watchLook(watch, standing)}>{watchLabel(watch, standing)}</StatusChip>
      </div>
      <p className="ws-text">{watchSentence(watch, standing, formatInstant)}</p>
      {looked ? <p className="ws-text ws-muted">{looked}</p> : null}
      {delivered ? <p className="ws-text ws-muted">{delivered}</p> : null}
      <form className="ws-form" onSubmit={event => {
        event.preventDefault();
        void act('save', 'POST', { onPush, every });
      }}>
        <div className="ws-field" role="group" aria-labelledby={group}>
          <p className="ws-field-label" id={group}>Scan it on its own</p>
          <label className="ws-text">
            <input type="checkbox" checked={onPush} onChange={event => { const { checked } = event.currentTarget; setEdit(now => ({ ...now, onPush: checked })); }} /> When {watch?.branch ?? 'its default branch'} moves
          </label>
        </div>
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={schedule}>And on a schedule</label>
          <select id={schedule} className="ws-select" value={every ?? ''}
            onChange={event => { const picked = SCHEDULES.find(one => one === event.currentTarget.value) ?? null; setEdit(now => ({ ...now, every: picked })); }}>
            {[null, ...SCHEDULES].map((one: Schedule | null) => <option key={one ?? 'none'} value={one ?? ''}>{everyLabel(one)}</option>)}
          </select>
        </div>
        <div className="ws-actions">
          <button type="submit" className="ws-btn ws-btn-secondary ws-btn-small" disabled={!onPush && !every} aria-disabled={busy ? true : undefined}>
            {label('save', submitLabel(live, { onPush, every }))}
          </button>
          {live ? (
            <>
              <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={busy ? true : undefined}
                onClick={() => { void act('pause', 'POST', { paused: !paused }); }}>{label('pause', paused ? 'Resume' : 'Pause')}</button>
              <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={busy ? true : undefined}
                onClick={() => { void act('end', 'DELETE'); }}>{label('end', 'Turn off')}</button>
            </>
          ) : null}
        </div>
      </form>
      {error ? <Callout tone="critical" alert>{error}</Callout> : null}
      {watch ? <BranchEvents assetId={assetId} asOf={[watch.lastLookAt, watch.lastDeliveryAt, watch.pending].join(' ')} send={send} onOpen={onOpen} /> : null}
    </section>
  );
}
