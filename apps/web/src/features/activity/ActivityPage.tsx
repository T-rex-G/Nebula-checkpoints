/*
 * Workspace -> Activity: the control plane's own record of this workspace, newest first.
 *
 * Each row is one decision the plane took and wrote in the same transaction as the change: a connection, a
 * repository added or removed, a scan requested or refused, a scan's steps, a finding decision. The decision is a
 * word and a shape (allowed, refused, recorded); its tint only adds to them. Nothing here is live: the page reads
 * what was recorded when it was opened, and says so.
 */

import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import type { ReactElement } from 'react';

import { Failed, Reading, When, loaded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import { ACTIVITY_PATH, MAX_EVENTS, actorLabel, decisionLabel, onlyDecision, readActivity, reasonLabel, stageLabel } from './activity-model.ts';
import type { Activity, Decision } from './activity-model.ts';

const UNREADABLE = 'The activity could not be read, so none is shown.';

/* A decision's mark: a shape for each, so the three differ without their tint. */
const DECISION_SHAPES: Readonly<Record<Decision, string>> = Object.freeze({
  allow: 'M3 8.5 6.5 12 13 4.5',
  deny: 'M4 4l8 8M12 4l-8 8',
  record: 'M4 8h8'
});

/* The status tone each decision's shape is drawn in; its word stays in ink. */
const DECISION_TONES: Readonly<Record<Decision, 'good' | 'critical' | 'info'>> = Object.freeze({ allow: 'good', deny: 'critical', record: 'info' });

function DecisionMark({ decision }: { readonly decision: Decision }): ReactElement {
  return (
    <span className="ws-sev" data-tone={DECISION_TONES[decision]}>
      <svg className="ws-sev-icon ws-act-icon" viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d={DECISION_SHAPES[decision]} /></svg>
      {decisionLabel(decision)}
    </span>
  );
}

/*
 * The activity, read once and again on request. A read again that fails keeps the list already shown and says
 * so beside it, so the reader's place and focus are not lost to an error page.
 */
function useActivity(deps: PageDeps): { readonly activity: Loaded<Activity>; readonly againFailed: string | null; readonly reload: () => void } {
  const send = useSend(deps);
  const [activity, setActivity] = useState<Loaded<Activity>>({ kind: 'loading' });
  const [againFailed, setAgainFailed] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    const read = async (): Promise<void> => {
      const answer = await send('GET', ACTIVITY_PATH);
      if (!live) return;
      const next = loaded(answer, readActivity, UNREADABLE);
      setAgainFailed(next.kind === 'failed' && attempt > 0 ? next.said : null);
      setActivity(now => (next.kind === 'failed' && now.kind === 'ready' ? now : next));
    };
    void read();
    return () => { live = false; };
  }, [send, attempt]);
  return { activity, againFailed, reload: useCallback(() => setAttempt(n => n + 1), []) };
}

const FILTERS: readonly { readonly value: Decision | 'all'; readonly label: string }[] = Object.freeze([
  { value: 'all', label: 'Everything' },
  { value: 'deny', label: 'Refused only' },
  { value: 'allow', label: 'Allowed only' },
  { value: 'record', label: 'Recorded only' }
]);
const isFilter = (value: string): value is Decision | 'all' => FILTERS.some(filter => filter.value === value);

export function ActivityPage({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const { activity, againFailed, reload } = useActivity(deps);
  const [shown, setShown] = useState<Decision | 'all'>('all');
  const filterId = useId();
  const events = useMemo(() => activity.kind === 'ready' ? onlyDecision(activity.value.events, shown) : [], [activity, shown]);
  if (activity.kind === 'loading') return <Reading what="the workspace's activity" />;
  if (activity.kind === 'failed') return <Failed said={activity.said} retry={reload} />;
  const { value } = activity;
  if (!value.events.length) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsActivityEmpty">
        <h2 className="ws-card-title" id="wsActivityEmpty">Nothing recorded yet</h2>
        <p className="ws-text">Connecting GitHub, adding a repository, running a scan and deciding about a finding each leave a record here.</p>
        <div className="ws-actions">{link('/workspace/management/integrations', 'Go to Integrations')}</div>
      </section>
    );
  }
  return (
    <section className="ws-card" aria-labelledby="wsActivityTitle">
      <h2 className="ws-card-title" id="wsActivityTitle">Recorded activity</h2>
      <p className="ws-text ws-muted">
        {value.truncated ? `The newest ${MAX_EVENTS} records; older ones are kept but not shown.` : `${value.events.length} records, newest first.`}{' '}
        Read when this page was opened.
      </p>
      {againFailed ? <p className="ws-notice" role="alert">{againFailed} The records below are from the earlier read.</p> : null}
      <div className="ws-filters">
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={filterId}>Show</label>
          <select id={filterId} className="ws-input ws-select" value={shown} onChange={event => { if (isFilter(event.target.value)) setShown(event.target.value); }}>
            {FILTERS.map(filter => <option key={filter.value} value={filter.value}>{filter.label}</option>)}
          </select>
        </div>
        <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary" onClick={reload}>Read again</button></div>
      </div>
      <p className={events.length === value.events.length ? 'ws-sr' : 'ws-text ws-muted'} role="status">
        {events.length === value.events.length ? 'Every record shown.' : `${events.length} of ${value.events.length} shown.`}
      </p>
      <ol className="ws-activity" aria-label="Recorded activity, newest first">
        {events.map((event, index) => (
          <li key={`${event.at}-${index}`} className={`ws-activity-item ws-activity-${event.decision}`}>
            <p className="ws-finding-line"><DecisionMark decision={event.decision} /><span>{stageLabel(event.stage)}: {reasonLabel(event.reason)}</span></p>
            <p className="ws-activity-meta">
              <When at={event.at} /> · {actorLabel(event.actor)}{event.fullName ? <> · {event.fullName}</> : null}
            </p>
          </li>
        ))}
      </ol>
    </section>
  );
}
