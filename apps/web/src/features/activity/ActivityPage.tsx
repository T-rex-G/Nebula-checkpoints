/*
 * Workspace -> Activity: the control plane's own record of this workspace, newest first.
 *
 * Each row is one decision the plane took and wrote in the same transaction as the change: a connection, a
 * repository added or removed, a scan requested or refused, a scan's steps, a finding decision. The decision is a
 * word and a shape (allowed, refused, recorded); its tint only adds to them. Nothing here is live: the page reads
 * what was recorded when it was opened and when asked to read again, says when, and marks what a read again found
 * that the read before did not.
 */

import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactElement } from 'react';

import { Callout, Failed, Reading, StatusChip, StatusMark, ToneIcon, When, loaded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import type { Look } from '../assets/assets-model.ts';
import {
  ACTIVITY_STAGES, actorLabel, activityPath, arrivals, arrivalsText, decisionCounts, decisionLabel, decisionLook, onlyDecision, readActivity,
  reasonLabel, shownText, stageLabel, stageNote, withKeys, withOlder
} from './activity-model.ts';
import type { Activity, ActivityQuery, Decision } from './activity-model.ts';

const UNREADABLE = 'The activity could not be read, so none is shown.';

/* A decision's mark: its word in ink, and a shape for each in its tone, so the three differ without their tone. */
function DecisionMark({ decision }: { readonly decision: Decision }): ReactElement {
  return <StatusMark look={decisionLook(decision)}>{decisionLabel(decision)}</StatusMark>;
}

interface Reads {
  readonly activity: Loaded<Activity>;
  readonly againFailed: string | null;
  /* An older page that could not be read; what is shown stays. */
  readonly olderFailed: string | null;
  readonly loadingOlder: boolean;
  readonly loadOlder: () => void;
  /* When the records shown were read, by this browser's clock. */
  readonly readAt: string | null;
  /* Keys the latest read holds and the successful read before it does not; null when there is nothing to compare or the reader has moved on. */
  readonly fresh: ReadonlySet<string> | null;
  readonly reload: () => void;
  readonly settle: () => void;
}

/*
 * The activity, its newest page read once and again on request, narrowed by the plane to the filter given, and older
 * pages added below on request. A read again that fails keeps the list already shown and says so beside it, so the
 * reader's place and focus are not lost to an error page. A read again that succeeds is compared with the read before,
 * by each event's id; the first read under a filter has nothing to be compared with.
 */
function useActivity(deps: PageDeps, filter: ActivityQuery): Reads {
  const send = useSend(deps);
  const [activity, setActivity] = useState<Loaded<Activity>>({ kind: 'loading' });
  const [againFailed, setAgainFailed] = useState<string | null>(null);
  const [olderFailed, setOlderFailed] = useState<string | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [readAt, setReadAt] = useState<string | null>(null);
  const [fresh, setFresh] = useState<ReadonlySet<string> | null>(null);
  const [attempt, setAttempt] = useState(0);
  const held = useRef<{ readonly path: string; readonly keys: ReadonlySet<string> } | null>(null);
  const path = activityPath(filter);
  useEffect(() => {
    let live = true;
    const read = async (): Promise<void> => {
      const answer = await send('GET', path);
      if (!live) return;
      const next = loaded(answer, readActivity, UNREADABLE);
      const again = held.current?.path === path;
      setAgainFailed(next.kind === 'failed' && again ? next.said : null);
      setOlderFailed(null);
      setActivity(now => (next.kind === 'failed' && now.kind === 'ready' && again ? now : next));
      if (next.kind !== 'ready') { setFresh(null); return; }
      const keys = withKeys(next.value.events).map(event => event.key);
      const before = again && attempt > 0 ? held.current?.keys ?? null : null;
      setFresh(before === null ? null : arrivals(before, keys));
      held.current = { path, keys: new Set(keys) };
      setReadAt(new Date().toISOString());
    };
    void read();
    return () => { live = false; };
  }, [send, attempt, path]);
  const cursor = activity.kind === 'ready' ? activity.value.nextCursor : null;
  const loadOlder = useCallback(() => {
    if (!cursor || loadingOlder) return;
    setLoadingOlder(true);
    void (async () => {
      const older = loaded(await send('GET', activityPath({ ...filter, before: cursor })), readActivity, UNREADABLE);
      setLoadingOlder(false);
      if (older.kind !== 'ready') { setOlderFailed(older.kind === 'failed' ? older.said : null); return; }
      setOlderFailed(null);
      setActivity(now => (now.kind === 'ready' ? { kind: 'ready', value: withOlder(now.value, older.value) } : now));
    })();
  }, [cursor, loadingOlder, send, filter]);
  return {
    activity, againFailed, olderFailed, loadingOlder, loadOlder, readAt, fresh,
    reload: useCallback(() => setAttempt(n => n + 1), []),
    settle: useCallback(() => setFresh(null), [])
  };
}

const FILTERS: readonly (Decision | 'all')[] = Object.freeze(['all', 'deny', 'allow', 'record']);
const filterLabel = (filter: Decision | 'all'): string => (filter === 'all' ? 'Everything' : decisionLabel(filter));

/* Arrived since the read before: a fact about the read, not a verdict on the record, so in ink. */
const NEW_LOOK: Look = Object.freeze({ tone: 'neutral', glyph: 'dot' });

/* Every stage a filter offers, or all of them. */
const ALL = 'all';

export function ActivityPage({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const [filter, setFilter] = useState<{ readonly stage: string | null; readonly assetId: string | null; readonly scanId: string | null }>(
    { stage: null, assetId: null, scanId: null }
  );
  const { activity, againFailed, olderFailed, loadingOlder, loadOlder, readAt, fresh, reload, settle } = useActivity(deps, filter);
  const [shown, setShown] = useState<Decision | 'all'>('all');
  const [repositories, setRepositories] = useState<ReadonlyMap<string, string>>(new Map());
  const filterId = useId();
  const stageId = useId();
  const repositoryId = useId();
  const keyed = useMemo(() => (activity.kind === 'ready' ? withKeys(activity.value.events) : []), [activity]);
  const events = useMemo(() => onlyDecision(keyed, shown), [keyed, shown]);
  const counts = useMemo(() => decisionCounts(keyed), [keyed]);
  /* The repositories a filter offers: every one the records read so far name, kept as filters narrow what is read. */
  useEffect(() => {
    setRepositories(now => {
      const named = keyed.filter(event => event.assetId && event.fullName && !now.has(event.assetId));
      return named.length ? new Map([...now, ...named.map(event => [event.assetId as string, event.fullName as string] as const)]) : now;
    });
  }, [keyed]);
  if (activity.kind === 'loading') return <Reading what="the workspace's activity" />;
  if (activity.kind === 'failed') return <Failed said={activity.said} retry={reload} />;
  const { value } = activity;
  const narrowed = filter.stage !== null || filter.assetId !== null || filter.scanId !== null;
  if (!value.events.length && !narrowed) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsActivityEmpty">
        <h2 className="ws-card-title" id="wsActivityEmpty">Nothing recorded yet</h2>
        <p className="ws-text">Connecting GitHub, adding a repository, running a scan and deciding about a finding each leave a record here.</p>
        <div className="ws-actions">{link('/workspace/management/integrations', 'Go to Integrations')}</div>
      </section>
    );
  }
  /* A new filter is not a new read: what the last read found stops being marked, so nothing is marked new by a filter. */
  const show = (decision: Decision | 'all'): void => { if (decision !== shown) { setShown(decision); settle(); } };
  /* A filter the plane applies is a new read, from the newest record. */
  const narrow = (next: Partial<typeof filter>): void => { setFilter(now => ({ ...now, ...next })); settle(); };
  const everything = events.length === value.events.length;
  const news = fresh === null ? null : arrivalsText(fresh.size, value.events.length, value.truncated);
  const scanName = filter.scanId ? keyed.find(event => event.scanId === filter.scanId)?.fullName ?? null : null;
  return (
    <section className="ws-card" aria-labelledby="wsActivityTitle">
      <h2 className="ws-card-title" id="wsActivityTitle">Recorded activity</h2>
      <p className="ws-text ws-muted">
        {value.truncated ? `The newest ${value.events.length} records read; older ones are kept and can be read below.` : `${value.events.length} records, newest first.`}{' '}
        {readAt ? <>Read <When at={readAt} />.</> : null}
      </p>
      {againFailed ? <Callout tone="critical" alert>{againFailed} The records below are from the earlier read.</Callout> : null}
      <div className="ws-toolbar">
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={stageId}>Stage</label>
          <select id={stageId} className="ws-select" value={filter.stage ?? ALL} onChange={event => narrow({ stage: event.target.value === ALL ? null : event.target.value })}>
            <option value={ALL}>Every stage</option>
            {ACTIVITY_STAGES.map(stage => <option key={stage} value={stage}>{stageLabel(stage)}</option>)}
          </select>
        </div>
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={repositoryId}>Repository</label>
          <select id={repositoryId} className="ws-select" value={filter.assetId ?? ALL} onChange={event => narrow({ assetId: event.target.value === ALL ? null : event.target.value })}>
            <option value={ALL}>Every repository</option>
            {[...repositories].sort((a, b) => a[1].localeCompare(b[1])).map(([assetId, name]) => <option key={assetId} value={assetId}>{name}</option>)}
          </select>
        </div>
      </div>
      {filter.scanId ? (
        <p className="ws-text">
          Showing one scan{scanName ? <> of <span className="ws-mono">{scanName}</span></> : null}.{' '}
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => narrow({ scanId: null })}>Show every scan</button>
        </p>
      ) : null}
      {!value.events.length ? <p className="ws-text ws-muted">No record matches these filters.</p> : null}
      <div className="ws-toolbar">
        <div className="ws-field">
          <span className="ws-field-label" id={filterId}>{value.truncated ? `Show, of the ${value.events.length} read` : 'Show'}</span>
          <div className="ws-toggles" role="group" aria-labelledby={filterId}>
            {FILTERS.map(filter => {
              const look = filter === 'all' ? null : decisionLook(filter);
              return (
                <button key={filter} type="button" className="ws-toggle" aria-pressed={filter === shown} data-tone={look?.tone} onClick={() => show(filter)}>
                  {look ? <ToneIcon glyph={look.glyph} /> : null}{filterLabel(filter)} <b>{counts[filter]}</b>
                </button>
              );
            })}
          </div>
        </div>
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary" onClick={reload}>Read again</button></div>
      </div>
      <p className={everything && news === null ? 'ws-sr' : 'ws-text ws-muted'} role="status">
        {news ? `${news} ` : null}{shownText(events.length, value.events.length, value.truncated)}
      </p>
      <ol className="ws-activity" aria-label="Recorded activity, newest first">
        {events.map(event => {
          const arrived = fresh?.has(event.key) === true;
          return (
            /* Only a refusal is edged, so what was refused stands out in a column of what went through. */
            <li key={event.key} className="ws-activity-item" data-tone={event.decision === 'deny' ? decisionLook(event.decision).tone : undefined}
              data-new={arrived ? 'true' : undefined}>
              <p className="ws-finding-line">
                <DecisionMark decision={event.decision} />
                <span>{stageLabel(event.stage)}: {reasonLabel(event.reason)}{stageNote(event) ? `, ${stageNote(event)}` : ''}</span>
                {arrived ? <StatusChip look={NEW_LOOK}>New since the last read</StatusChip> : null}
              </p>
              <p className="ws-activity-when"><When at={event.at} /></p>
              <p className="ws-activity-meta">
                {actorLabel(event.actor)}{event.fullName ? <> · <span className="ws-mono">{event.fullName}</span></> : null}
                {event.scanId && event.scanId !== filter.scanId ? (
                  <> · <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => narrow({ scanId: event.scanId })}>This scan's history</button></>
                ) : null}
              </p>
            </li>
          );
        })}
      </ol>
      {olderFailed ? <Callout tone="critical" alert>{olderFailed} The records above are kept.</Callout> : null}
      {value.nextCursor ? (
        <div className="ws-actions">
          <button type="button" className="ws-btn ws-btn-secondary" disabled={loadingOlder} onClick={loadOlder}>{loadingOlder ? 'Reading older records…' : 'Read older records'}</button>
        </div>
      ) : null}
    </section>
  );
}
