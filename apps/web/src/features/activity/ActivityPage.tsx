/*
 * Workspace -> Activity: the control plane's own record of this workspace, newest first, day by day.
 *
 * Each record is one decision the plane took and wrote in the same transaction as the change: a connection, a
 * repository added or removed, a scan requested or refused, a scan's steps, a finding decision. Each says what
 * happened in words, where a scan stood when it stopped or was refused, what followed, who did it, and leads to the
 * scan, the findings or the connection it is about. The decision is a word and a shape (allowed, refused, recorded);
 * its tint only adds to them.
 *
 * Narrowing is by stage, decision and repository, among the records read, each choice with how many it would show;
 * older records are read on request, and one scan's whole history is the plane's to narrow to. The page reads what was
 * recorded when it was opened and when asked to read again, and says when; from there it follows what is recorded next
 * (use-live-activity.ts), and says whether it is being told of it. What came since the read is marked, either way.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { Callout, Failed, LeavesFocus, Reading, StatusChip, StatusMark, ToneIcon, When, afterAgain, loaded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import { isNothingHere } from '../assets/assets-model.ts';
import type { Look } from '../assets/assets-model.ts';
import {
  ACTIVITY_STAGES, NO_FACETS, actorLabel, activityPath, arrivals, arrivalsText, byDay, dayHeading, decisionCounts, decisionLabel, decisionLook, eventLink,
  facetCounts, followingView, listedOf, localDay, meaningOf, narrowed, readActivity, reasonLabel, shownText, stageLabel, stageNote, stepsText, viewAddress, viewNamed, withKeys,
  olderStillApplies, withNewer, withOlder
} from './activity-model.ts';
import type { Activity, ActivityEvent, ActivityQuery, Decision, Facets, Following, KeyedEvent, ShownRead } from './activity-model.ts';
import { useLiveActivity } from './use-live-activity.ts';
import { shortCommit } from '../code-security/scan-model.ts';

const UNREADABLE = 'The activity could not be read.';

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
  /*
   * Keys the latest read holds and the successful read before it does not, and those of what came since it; null when
   * there is nothing to compare or the reader has moved on.
   */
  readonly fresh: ReadonlySet<string> | null;
  /* Whether the page is being told of what is recorded next. */
  readonly following: Following;
  readonly reload: () => void;
  readonly settle: () => void;
}

/* The most records followed onto one page since its read; past it the page is told no more until it reads again, and says so. What the reader has opened below stays. */
const MOST_FOLLOWED = 1000;
const NONE: ReadonlySet<string> = new Set();

/*
 * The activity, its newest page read once and again on request, narrowed by the plane to the filter given, and older
 * pages added below on request. A read again that fails keeps the list already shown and says so beside it, so the
 * reader's place and focus are not lost to an error page; one answered that there is nothing here for the reader any
 * more takes the list away. A read again that succeeds is compared with the read before, by each event's id; the first
 * read under a filter has nothing to be compared with.
 */
function useActivity(deps: PageDeps, workspaceId: string, filter: ActivityQuery): Reads {
  const send = useSend(deps);
  const [activity, setActivity] = useState<Loaded<Activity>>({ kind: 'loading' });
  const [againFailed, setAgainFailed] = useState<string | null>(null);
  const [olderFailed, setOlderFailed] = useState<string | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [readAt, setReadAt] = useState<string | null>(null);
  /* What the read holds and the one before it does not, until the reader moves on; and what comes after the read. */
  const [found, setFound] = useState<ReadonlySet<string> | null>(null);
  const [followed, setFollowed] = useState(NONE);
  const [full, setFull] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const held = useRef<{ readonly path: string; readonly keys: ReadonlySet<string> } | null>(null);
  const shown = useRef<ShownRead>({ path: '', generation: 0 });
  const path = activityPath(filter);
  useEffect(() => {
    let live = true;
    const read = async (): Promise<void> => {
      const answer = await send('GET', path);
      if (!live) return;
      shown.current = { path, generation: shown.current.generation + 1 };
      const next = loaded(answer, readActivity, UNREADABLE);
      const again = held.current?.path === path;
      setAgainFailed(next.kind === 'failed' && again ? next.said : null);
      setOlderFailed(null);
      setActivity(now => (again ? afterAgain(now, next, answer) : next));
      if (next.kind !== 'ready') { setFound(null); return; }
      const keys = withKeys(next.value.events).map(event => event.key);
      const before = again && attempt > 0 ? held.current?.keys ?? null : null;
      setFound(before === null ? null : arrivals(before, keys));
      setFollowed(NONE);
      setFull(false);
      held.current = { path, keys: new Set(keys) };
      setReadAt(new Date().toISOString());
    };
    void read();
    return () => { live = false; };
  }, [send, attempt, path]);
  const reload = useCallback(() => setAttempt(n => n + 1), []);
  /* What is recorded next, from where the read left off, of the scan alone where one is chosen. */
  const came = (events: readonly ActivityEvent[]): void => {
    if (held.current?.path !== path || activity.kind !== 'ready') return;
    const shownIds = new Set(activity.value.events.map(event => event.eventId));
    const news = events.filter(event => !shownIds.has(event.eventId) && (!filter.scanId || event.scanId === filter.scanId));
    if (againFailed) reload();
    if (!news.length) return;
    if (followed.size + news.length > MOST_FOLLOWED) { setFull(true); return; }
    setActivity(now => (now.kind === 'ready' ? { kind: 'ready', value: withNewer(now.value, news) } : now));
    setFollowed(now => new Set([...now, ...news.map(event => event.eventId)]));
  };
  const from = activity.kind === 'ready' && !full ? activity.value.liveCursor : null;
  /* A read again that failed is made once more when the service is heard again: what it said is no longer so. */
  const following = useLiveActivity(from && workspaceId, from, { onOpen: () => { if (againFailed) reload(); }, onEvents: came, onStale: reload });
  const fresh = useMemo(() => (found === null && !followed.size ? null : new Set([...(found ?? []), ...followed])), [found, followed]);
  const cursor = activity.kind === 'ready' ? activity.value.nextCursor : null;
  const loadOlder = useCallback(() => {
    const asked = shown.current;
    if (!cursor || loadingOlder || asked.path !== path) return;
    setLoadingOlder(true);
    void (async () => {
      const answer = await send('GET', activityPath({ ...filter, before: cursor }));
      const older = loaded(answer, readActivity, UNREADABLE);
      setLoadingOlder(false);
      if (!olderStillApplies(asked, shown.current)) return;
      /* Older records that are not there for the reader any more: whether those shown still are is asked at once. */
      if (isNothingHere(answer)) { reload(); return; }
      if (older.kind !== 'ready') { setOlderFailed(older.kind === 'failed' ? older.said : null); return; }
      setOlderFailed(null);
      setActivity(now => (now.kind === 'ready' ? { kind: 'ready', value: withOlder(now.value, older.value) } : now));
    })();
  }, [cursor, loadingOlder, send, filter, path, reload]);
  return {
    activity, againFailed, olderFailed, loadingOlder, loadOlder, readAt, fresh, following, reload,
    settle: useCallback(() => setFound(null), [])
  };
}

/*
 * Whether the page is being told, and what that means for the reader. It is said aloud when it stops and when it is so
 * again, and not each time it connects anew; what was said aloud goes once it is no longer so.
 */
function FollowingSaid({ following, children }: { readonly following: Following; readonly children?: ReactNode }): ReactElement {
  const view = followingView(following);
  const was = useRef(following);
  const stopped = useRef(false);
  const [aloud, setAloud] = useState('');
  useEffect(() => {
    if (following === 'connecting') setAloud('');
    if (following === 'off' && was.current !== 'off') {
      stopped.current = true;
      setAloud(followingView('off').sentence);
    }
    if (following === 'live' && stopped.current) {
      stopped.current = false;
      setAloud(followingView('live').sentence);
    }
    was.current = following;
  }, [following]);
  return (
    <>
      <StatusChip look={view.look}>{view.label}</StatusChip>
      <p className="ws-text ws-muted">{children} {view.sentence}</p>
      <p className="ws-sr" aria-live="polite">{aloud}</p>
    </>
  );
}

const DECISIONS: readonly Decision[] = Object.freeze(['deny', 'allow', 'record']);

/* Arrived since the read before: a fact about the read, not a verdict on the record, so in ink. */
const NEW_LOOK: Look = Object.freeze({ tone: 'neutral', glyph: 'dot' });

/* Every value of a facet, which is no narrowing. */
const ALL = 'all';
const DAY_MS = 86_400_000;

/* A choice among the records read, each value with how many it would show; a value chosen that the records no longer hold stays offered, at none. */
function FacetSelect({ label, value, options, onChange }: {
  readonly label: string; readonly value: string | null; readonly options: readonly { readonly value: string; readonly label: string; readonly count: number }[];
  readonly onChange: (value: string | null) => void;
}): ReactElement {
  const id = useId();
  return (
    <div className="ws-field">
      <label className="ws-field-label" htmlFor={id}>{label}</label>
      <select id={id} className="ws-select" value={value ?? ALL} onChange={event => onChange(event.target.value === ALL ? null : event.target.value)}>
        <option value={ALL}>Any</option>
        {options.map(option => <option key={option.value} value={option.value}>{option.label} ({option.count})</option>)}
      </select>
    </div>
  );
}

/* One record: what happened in words, what followed, who, and where it leads. */
function EventRow({ event, arrived, focusedScan, onScan, link }: {
  readonly event: KeyedEvent; readonly arrived: boolean; readonly focusedScan: string | null; readonly onScan: (scanId: string) => void; readonly link: PageLinkOf;
}): ReactElement {
  const note = stageNote(event);
  const meaning = meaningOf(event);
  const to = eventLink(event);
  return (
    /* Only a refusal is edged, so what was refused stands out in a column of what went through. */
    <li className="ws-activity-item" data-tone={event.decision === 'deny' ? decisionLook(event.decision).tone : undefined} data-new={arrived ? 'true' : undefined}>
      <p className="ws-activity-when"><time dateTime={event.at}>{new Date(event.at).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}</time></p>
      <div className="ws-activity-body">
        <p className="ws-finding-line">
          <DecisionMark decision={event.decision} />
          <span className="ws-activity-what">{stageLabel(event.stage)}: {reasonLabel(event.reason)}{note ? `, ${note}` : ''}</span>
          {arrived ? <StatusChip look={NEW_LOOK}>New since the last read</StatusChip> : null}
        </p>
        {meaning ? <p className="ws-activity-meaning">{meaning}</p> : null}
        <p className="ws-activity-meta">
          {actorLabel(event.actor)}{event.fullName ? <> · <span className="ws-mono">{event.fullName}</span></> : null}
          {event.commit ? <> at <span className="ws-mono">{shortCommit(event.commit)}</span></> : null}
          {to ? <> · {link(to.to, to.text, `${to.text}: ${stageLabel(event.stage)}, ${reasonLabel(event.reason)}${event.fullName ? `, ${event.fullName}` : ''}`)}</> : null}
          {event.scanId && event.scanId !== focusedScan ? (
            <> · <button type="button" className="ws-link-button" onClick={() => onScan(event.scanId as string)}>Only this scan</button></>
          ) : null}
        </p>
      </div>
    </li>
  );
}

const TITLE_ID = 'wsActivityTitle';
const EVERY_SCAN_ID = 'wsActivityEvery';
const READ_AGAIN_ID = 'wsActivityAgain';
const OLDEST_ID = 'wsActivityOldest';

export function ActivityPage({ deps, link, workspaceId }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly workspaceId: string }): ReactElement {
  const [opened] = useState(() => viewNamed(window.location.search));
  /* The plane narrows to one scan, so its whole history is read; stage, decision and repository narrow what was read. */
  const [scan, setScan] = useState<ActivityQuery>({ scanId: opened.scanId });
  const { activity, againFailed, olderFailed, loadingOlder, loadOlder, readAt, fresh, following, reload, settle } = useActivity(deps, workspaceId, scan);
  const [facets, setFacets] = useState<Facets>(opened.facets);
  const [everything, setEverything] = useState(opened.everything);
  const [decisionId, showId] = [useId(), useId()];
  const view = useMemo(() => ({ facets, scanId: scan.scanId ?? null, everything }), [facets, scan, everything]);
  useEffect(() => {
    const address = viewAddress(view);
    if (address !== window.location.search) window.history.replaceState(window.history.state, '', `${window.location.pathname}${address}`);
  }, [view]);
  const { listed: keyed, steps } = useMemo(() => listedOf(activity.kind === 'ready' ? withKeys(activity.value.events) : [], view), [activity, view]);
  const events = useMemo(() => narrowed(keyed, facets), [keyed, facets]);
  /*
   * Narrowing to one scan, or back to every scan, takes away the button pressed: focus goes on to the way back, or to
   * the records' heading, once they are shown. Clearing the filters takes Clear filters away, so focus goes to Read
   * again; the last of the older records takes Read older records' place, and focus with it.
   */
  const handTo = useRef<string | null>(null);
  useEffect(() => {
    if (activity.kind !== 'ready' || !handTo.current || loadingOlder) return;
    document.getElementById(handTo.current)?.focus();
    handTo.current = null;
  }, [activity, scan, facets, loadingOlder]);
  if (activity.kind === 'loading') return <Reading what="Reading the workspace's activity…" />;
  if (activity.kind === 'failed') return <Failed said={activity.said} retry={reload} takesFocus={activity.isGone} />;
  const { value } = activity;
  const failedAgain = againFailed ? <Callout tone="critical" alert>{againFailed} {value.events.length ? 'The records below are from the earlier read.' : 'This is what the earlier read found.'}</Callout> : null;
  if (!value.events.length && !scan.scanId) {
    return (
      <LeavesFocus to={() => { handTo.current = READ_AGAIN_ID; }}>
        <section className="ws-card ws-card-quiet" aria-labelledby="wsActivityEmpty">
          <div className="ws-block-head">
            <h2 className="ws-card-title" id="wsActivityEmpty">Nothing recorded yet</h2>
            <FollowingSaid following={following} />
          </div>
          {failedAgain}
          <p className="ws-text">Connecting GitHub, adding a repository, running a scan and deciding about a finding each leave a record here.</p>
          <div className="ws-actions">
            {link('/workspace/management/integrations', 'Go to Integrations')}
            <button type="button" className="ws-btn ws-btn-secondary" onClick={reload}>Read again</button>
          </div>
        </section>
      </LeavesFocus>
    );
  }
  /* A new narrowing is not a new read: what the last read found stops being marked, so nothing is marked new by a filter. */
  const narrow = (next: Partial<Facets>): void => { setFacets(now => ({ ...now, ...next })); settle(); };
  const focus = (scanId: string | null): void => {
    handTo.current = scanId ? EVERY_SCAN_ID : TITLE_ID;
    setScan({ scanId });
    setFacets(NO_FACETS);
    settle();
  };
  const counts = decisionCounts(narrowed(keyed, { ...facets, decision: null }));
  const stages = facetCounts(keyed, facets, 'stage');
  const repositories = facetCounts(keyed, facets, 'assetId');
  /* Named by any record read, also one that is not listed; and one that the address narrows to is offered whether a record names it or not, or the filter in force would read "Any". */
  const names = new Map([...(facets.assetId ? [[facets.assetId, 'The repository in the address'] as const] : []),
    ...value.events.flatMap(event => (event.assetId && event.fullName ? [[event.assetId, event.fullName] as const] : []))]);
  const stageOptions = [...new Set([...ACTIVITY_STAGES, ...keyed.map(event => event.stage)])]
    .filter(stage => stages.has(stage) || stage === facets.stage).map(stage => ({ value: stage, label: stageLabel(stage), count: stages.get(stage) ?? 0 }));
  const repositoryOptions = [...names].filter(([assetId]) => repositories.has(assetId) || assetId === facets.assetId)
    .sort((a, b) => a[1].localeCompare(b[1])).map(([assetId, name]) => ({ value: assetId, label: name, count: repositories.get(assetId) ?? 0 }));
  /* What is told as new is marked in the list: a step on the way that is not listed is counted apart. */
  const arrived = keyed.filter(event => fresh?.has(event.key)).length;
  const news = fresh === null ? null : arrivalsText(arrived, keyed.length, value.truncated, fresh.size - arrived);
  const isAll = events.length === value.events.length;
  const scanName = scan.scanId ? keyed.find(event => event.scanId === scan.scanId)?.fullName ?? null : null;
  const today = localDay(new Date().toISOString());
  const yesterday = localDay(new Date(Date.now() - DAY_MS).toISOString());
  const anyFacet = facets.stage !== null || facets.decision !== null || facets.assetId !== null;
  return (
    <section className="ws-card ws-activity-card" aria-labelledby={TITLE_ID}>
      <div className="ws-block-head">
        <h2 className="ws-card-title" id={TITLE_ID} tabIndex={-1}>Recorded activity</h2>
        <FollowingSaid following={following}>
          {value.truncated ? `The newest ${value.events.length} records read; older ones are kept and can be read below.` : `${value.events.length} records, newest first.`}{' '}
          {readAt ? <>Read <When at={readAt} />.</> : null}
        </FollowingSaid>
      </div>
      {failedAgain}
      {scan.scanId ? (
        <div className="ws-activity-focus">
          <p className="ws-text">Every record of one scan{scanName ? <> of <span className="ws-mono">{scanName}</span></> : null}, as the plane keeps them.</p>
          <button type="button" id={EVERY_SCAN_ID} className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => focus(null)}>Every scan</button>
        </div>
      ) : null}
      <div className="ws-activity-filters" role="group" aria-label="Narrow the records read">
        {scan.scanId ? null : (
          <div className="ws-field ws-activity-show">
            <span className="ws-field-label" id={showId}>Show</span>
            <div className="ws-toggles" role="group" aria-labelledby={showId}>
              <button type="button" className="ws-toggle" aria-pressed={!everything} onClick={() => { setEverything(false); settle(); }}>What came of things</button>
              <button type="button" className="ws-toggle" aria-pressed={everything} onClick={() => { setEverything(true); settle(); }}>Every record</button>
            </div>
          </div>
        )}
        <div className="ws-field ws-activity-decisions">
          <span className="ws-field-label" id={decisionId}>{value.truncated ? `Decision, of the ${keyed.length} ${steps ? 'listed' : 'read'}` : 'Decision'}</span>
          <div className="ws-toggles" role="group" aria-labelledby={decisionId}>
            <button type="button" className="ws-toggle" aria-pressed={facets.decision === null} onClick={() => narrow({ decision: null })}>
              Everything <b>{counts.all}</b>
            </button>
            {DECISIONS.map(decision => {
              const look = decisionLook(decision);
              return (
                <button key={decision} type="button" className="ws-toggle" aria-pressed={facets.decision === decision} data-tone={look.tone}
                  onClick={() => narrow({ decision: facets.decision === decision ? null : decision })}>
                  <ToneIcon glyph={look.glyph} />{decisionLabel(decision)} <b>{counts[decision]}</b>
                </button>
              );
            })}
          </div>
        </div>
        <FacetSelect label="Stage" value={facets.stage} options={stageOptions} onChange={stage => narrow({ stage })} />
        <FacetSelect label="Repository or site" value={facets.assetId} options={repositoryOptions} onChange={assetId => narrow({ assetId })} />
        <div className="ws-actions ws-activity-tools">
          {anyFacet ? <button type="button" className="ws-btn ws-btn-secondary" onClick={() => { handTo.current = READ_AGAIN_ID; narrow(NO_FACETS); }}>Clear filters</button> : null}
          <button type="button" id={READ_AGAIN_ID} className="ws-btn ws-btn-secondary" onClick={reload}>Read again</button>
        </div>
      </div>
      <p className={isAll && news === null ? 'ws-sr' : 'ws-text ws-muted'} role="status">
        {news ? `${news} ` : null}{shownText(events.length, value.events.length, value.truncated)}{steps ? ` ${stepsText(steps)}` : ''}
      </p>
      {!events.length ? <p className="ws-text ws-muted">No record read matches these filters.{value.nextCursor ? ' Older records may: read them below.' : ''}</p> : null}
      {byDay(events).map(({ day, events: held }) => (
        <section key={day} className="ws-activity-day" aria-label={`${dayHeading(day, today, yesterday)}, ${held.length} ${held.length === 1 ? 'record' : 'records'}`}>
          <h3 className="ws-activity-date">{dayHeading(day, today, yesterday)} <span className="ws-muted">{held.length}</span></h3>
          <ol className="ws-activity">
            {held.map(event => (
              <EventRow key={event.key} event={event} arrived={fresh?.has(event.key) === true} focusedScan={scan.scanId ?? null} onScan={focus} link={link} />
            ))}
          </ol>
        </section>
      ))}
      {olderFailed ? <Callout tone="critical" alert>{olderFailed} The records above are kept.</Callout> : null}
      {value.nextCursor ? (
        <div className="ws-actions">
          {/* aria-disabled, not disabled, while it reads: a disabled button drops focus. */}
          <button type="button" className="ws-btn ws-btn-secondary" aria-disabled={loadingOlder || undefined} onClick={() => { handTo.current = OLDEST_ID; loadOlder(); }}>
            {loadingOlder ? 'Reading older records…' : 'Read older records'}
          </button>
        </div>
      ) : <p className="ws-text ws-muted" id={OLDEST_ID} tabIndex={-1}>{value.events.length ? 'That is the oldest record kept.' : ''}</p>}
    </section>
  );
}
