/*
 * The workspace's first page (NX-6, NX-8, NX-9): six figures, how findings came and went, what to do first, and then
 * what is known of coverage, advisories, earlier results, monitoring, each repository, the sites apart from them, and
 * the latest records. What stands now is one answer of the service, of one moment (posture-model.ts); how it was is
 * another (trends-model.ts), so that the figures of now never wait for it and stand where there is none.
 *
 * Each part reads only what its page may show: a part whose capability is not available here says so once and asks
 * nothing. Nothing is shown as clean that was not read in full, and no figure is given without what it is out of. The page
 * reads again when the service records something, and says of which moment it is.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactElement } from 'react';

import type { WorkspaceContract } from '../../../../../packages/contracts/src/workspace-contract.ts';
import { capabilityOf } from '../../account/workspace-routes.ts';
import { AtTitle, Skeleton } from '../../components/controls.tsx';
import { OVERVIEW_PATH, readOverview } from '../assets/assets-model.ts';
import type { Answer, Overview } from '../assets/assets-model.ts';
import { Callout, Failed, LeavesFocus, StatusMark, goBackHere, loaded, useHeld, useReturn, useSend } from '../assets/AssetPages.tsx';
import type { Held, Loaded, PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import { useAskAgain } from '../code-security/use-ask-again.ts';
import { WATCHES_PATH, readWatches } from '../code-security/watch-model.ts';
import type { Watches } from '../code-security/watch-model.ts';
import { ACTIVITY_PATH, actorLabel, decisionLook, eventLink, isStep, readActivity, reasonLabel, stageLabel, withKeys } from '../activity/activity-model.ts';
import type { Activity } from '../activity/activity-model.ts';
import { spread, useLiveActivity, useSoon } from '../activity/use-live-activity.ts';
import { SITES_PAGE, SITES_PATH, SITE_SEVERITIES, readSiteList } from '../sites/sites-model.ts';
import type { SiteList } from '../sites/sites-model.ts';
import { LifecyclePanel } from './LifecyclePanel.tsx';
import { OverviewBar } from './OverviewBar.tsx';
import type { Choice } from './OverviewBar.tsx';
import { Kpis } from './OverviewKpis.tsx';
import { ActionsPanel, AdvisoryPanel, AssurancePanel, CoveragePanel, MonitoringPanel, SeverityPanel } from './OverviewPanels.tsx';
import { Line, Panel } from './Panel.tsx';
import { RepositoryPanel } from './RepositoryPanel.tsx';
import { agoText, historyOf, isHistoryOf, namedNow } from './overview-figures.ts';
import { datesOf, dayOf, isOfAccount, ofAccount, ofKind, readView, searchOf, trendsPath } from './overview-view.ts';
import type { OverviewView } from './overview-view.ts';
import { activityLink, isAwaiting, openFigures, posturePath, postureRows, readPosture } from './posture-model.ts';
import type { Posture } from './posture-model.ts';
import { readTrends } from './trends-model.ts';
import type { Trends } from './trends-model.ts';
import { nextSteps, siteFigures, siteSentence, stepsDone } from './workspace-overview.ts';
import type { CoveragePart, NextStep, StepState } from './workspace-overview.ts';

/* An answer that is asked for only where its page may show it; none is where it may not. */
const readOf = <T,>(may: boolean, held: Held<T>): Loaded<T> | null => (may ? held.read : null);
/* Why a part could not be read; where an earlier read of it is still shown, that is said too. */
function whyNot<T>({ failed, read }: Held<T>): string | null {
  if (failed) return `${failed} What is shown of it is as last updated.`;
  return read.kind === 'failed' ? read.said : null;
}

/* Each of these parts that could not be read, by its name and with why: one that is told of alone would hide the others. What several of them say alike is said once. */
function notRead(parts: readonly (readonly [string, string | null])[]): string | null {
  const reasons = [...new Set(parts.flatMap(([, why]) => why ?? []))];
  return reasons.map(why => `${parts.filter(one => one[1] === why).map(([name]) => name).join(', ')}: ${why}`).join(' ') || null;
}

/* A read that failed is made once more without being asked for, some seconds later: when many ask at once the service turns some of them away. After that it is the reader's to ask. */
const ONCE_MORE_MS = 4_000;
function useOnceMore({ at, failed, read }: Held<unknown>, again: () => void): void {
  const isTried = useRef(false);
  const isFailed = failed !== null || read.kind === 'failed';
  useEffect(() => { isTried.current = false; }, [at]);
  useEffect(() => {
    if (!isFailed || isTried.current) return undefined;
    const timer = window.setTimeout(() => { isTried.current = true; again(); }, spread(ONCE_MORE_MS));
    return () => window.clearTimeout(timer);
  }, [isFailed, again]);
}

const STEP_GLYPHS: Readonly<Record<StepState, string>> = Object.freeze({
  done: 'M3 8.5 6.5 12 13 4.5', attention: 'M8 3.5v5M8 11.5h.01', current: '', upcoming: '', unavailable: 'M4 8h8', unknown: ''
});

/* Steps in order, each with its state in a shape and in words, and what is done there if anything is. */
export function StepList<S extends Pick<NextStep, 'title' | 'detail' | 'state'> & { readonly id: string }>({ steps, label, action }: {
  readonly steps: readonly S[]; readonly label?: string; readonly action?: (step: S) => ReactElement | null;
}): ReactElement {
  return (
    <ol className="ws-stepper" aria-label={label}>
      {steps.map((one, at) => (
        <li key={one.id} className="ws-stepper-step" data-state={one.state} aria-current={one.state === 'current' ? 'step' : undefined}>
          <span className="ws-stepper-mark" aria-hidden="true">
            {STEP_GLYPHS[one.state] ? <svg viewBox="0 0 16 16" focusable="false"><path d={STEP_GLYPHS[one.state]} /></svg> : at + 1}
          </span>
          <div className="ws-stepper-body">
            <p className="ws-stepper-title">{one.title}<span className="ws-sr">{`, ${STEP_WORDS[one.state]}`}</span></p>
            <p className="ws-stepper-detail">{one.detail}</p>
            {action?.(one) ?? null}
          </div>
        </li>
      ))}
    </ol>
  );
}
const STEP_WORDS: Readonly<Record<StepState, string>> = Object.freeze({
  done: 'done', current: 'the next to take', upcoming: 'to come', attention: 'needs attention', unavailable: 'not offered here', unknown: 'not known'
});

/* The way into an empty workspace, step by step; and once something was read, one line for as long as a step is left that is not the daily work. */
function Steps({ steps, link }: { readonly steps: readonly NextStep[]; readonly link: PageLinkOf }): ReactElement {
  return (
    <Panel id="wsNextTitle" title="Setup" className="ws-next" end={<span className="ws-card-meta">{stepsDone(steps)}</span>}>
      <StepList steps={steps} action={one => (one.to && one.state !== 'upcoming' ? <div className="ws-stepper-action">{link(one.to, one.action)}</div> : null)} />
    </Panel>
  );
}
function StepsLine({ steps, link }: { readonly steps: readonly NextStep[]; readonly link: PageLinkOf }): ReactElement | null {
  const next = steps.find(one => one.id !== 'review' && (one.state === 'current' || one.state === 'upcoming'));
  if (!next?.to) return null;
  return <p className="ws-row-meta ws-setup">Setup: {stepsDone(steps)}. {link(next.to, next.action)}</p>;
}

/* The latest records that say what came of something: what was refused, decided, published or changed. Each step on the way is on the Activity page. */
const RECENT_EVENTS = 5;
function RecentPanel({ activity, view, now, link }: { readonly activity: Activity; readonly view: OverviewView; readonly now: string; readonly link: PageLinkOf }): ReactElement {
  const own = activity.events.filter(event => (view.assetId === null || event.assetId === view.assetId) && (view.account === null || (event.fullName !== null && isOfAccount(view, event.fullName))));
  const events = withKeys(own.filter(event => !isStep(event)).slice(0, RECENT_EVENTS));
  return (
    <Panel id="wsRecentActivityTitle" title="Recent activity" end={link(activityLink(view), 'All activity')}>
      {events.length ? (
        <ul className="ws-feed">
          {events.map(event => {
            const to = eventLink(event);
            const said = `${stageLabel(event.stage)}: ${reasonLabel(event.reason)}`;
            return (
              <li key={event.key} className="ws-feed-item">
                <StatusMark look={decisionLook(event.decision)}>{to ? link(to.to, said, `${said}${event.fullName ? `, ${event.fullName}` : ''}: ${to.text}`, 'ws-cell-link') : said}</StatusMark>
                <span className="ws-feed-where">{event.fullName ?? actorLabel(event.actor)}</span>
                <time className="ws-feed-when" dateTime={event.at}>{agoText(event.at, now)}<span className="ws-sr"> ago</span></time>
              </li>
            );
          })}
        </ul>
      ) : <p className="ws-text ws-muted">{activity.events.length ? `None among the latest ${activity.events.length} records.` : 'Nothing has been recorded yet.'}</p>}
    </Panel>
  );
}

/* The workspace's names and what their approved checks showed. It is of what a site publishes, and never added to what was read of code. */
function SitesPanel({ list, link }: { readonly list: SiteList; readonly link: PageLinkOf }): ReactElement {
  const { names, proven, approved, current, findings } = siteFigures(list);
  return (
    <Panel id="wsOverviewSitesTitle" title="Domains & sites" end={link(SITES_PAGE, 'All sites')}
      about={<p>What passive checks read of the names proven here: only what a site publishes, and not whether it can be attacked. None of it is counted among the findings in code.</p>}>
      {names ? (
        <ul className="ws-lines">
          <Line mark={null} label="Control proven">{proven} of {names}</Line>
          <Line mark={null} label="Checks with a current answer">{current} of {approved}</Line>
          {SITE_SEVERITIES.map(severity => (
            <Line key={severity} mark={<span className="ws-rating" data-severity={severity} aria-hidden="true" />} label={`${severity.charAt(0).toUpperCase()}${severity.slice(1)}`} isNone={!findings[severity]}>{findings[severity]}</Line>
          ))}
        </ul>
      ) : <p className="ws-text ws-muted">No domain or site is registered.</p>}
      {names || list.checks === 'off' ? <p className="ws-row-meta">{siteSentence(siteFigures(list), list.checks)}</p> : null}
    </Panel>
  );
}

/* Said after the name of the part that it is of. */
const UNREADABLE = 'The answer could not be read.';
const takePosture = (answer: Answer | null): Loaded<Posture> => loaded(answer, readPosture, 'The workspace\'s posture could not be read, so nothing is shown.');
const takeTrends = (answer: Answer | null): Loaded<Trends> => loaded(answer, readTrends, UNREADABLE);
const takeOverview = (answer: Answer | null): Loaded<Overview> => loaded(answer, readOverview, UNREADABLE);
const takeActivity = (answer: Answer | null): Loaded<Activity> => loaded(answer, readActivity, UNREADABLE);
const takeSites = (answer: Answer | null): Loaded<SiteList> => loaded(answer, readSiteList, UNREADABLE);
const takeWatches = (answer: Answer | null): Loaded<Watches> => loaded(answer, readWatches, UNREADABLE);
const ready = <T,>(value: Loaded<T> | null): T | null => (value?.kind === 'ready' ? value.value : null);
/* Selected and listed, as the repositories are that the service counts. */
const isInUse = ({ selected, presence }: Overview['repositories'][number]): boolean => selected && presence === 'listed';
/* The records about domains and sites: they move no figure of the repositories. */
const OF_SITES = 'site';

/*
 * The view as the address has it, kept there without adding to history: a reload, a bookmark or a link opens the same.
 * Days opened in the chart are a step of their own, so that the browser's Back leaves them too.
 */
interface OpenedStep { readonly opened?: boolean }
const isOpenedStep = (): boolean => (window.history.state as OpenedStep | null)?.opened === true;
function useView(today: string): { readonly view: OverviewView; readonly change: (view: OverviewView) => void; readonly open: (view: OverviewView) => void; readonly back: () => void } {
  const [view, setView] = useState(() => readView(window.location.search, today));
  const addressOf = (next: OverviewView): string => `${window.location.pathname}${searchOf(next)}`;
  const change = useCallback((next: OverviewView): void => { window.history.replaceState(window.history.state, '', addressOf(next)); setView(next); }, []);
  const open = useCallback((next: OverviewView): void => {
    if (isOpenedStep()) { change(next); return; }
    window.history.pushState({ opened: true } satisfies OpenedStep, '', addressOf(next));
    setView(next);
  }, [change]);
  /* What else was chosen since then stays chosen. */
  const back = (): void => {
    const land = (): void => change({ ...view, dates: null });
    if (isOpenedStep()) goBackHere(land); else land();
  };
  return { view, change, open, back };
}

const Waiting = (): ReactElement => (
  <Skeleton what="Loading the overview…">
    <div className="ws-wait-kpis" /><div className="ws-wait-pair"><div /><div /></div><div className="ws-wait-three"><div /><div /><div /></div>
  </Skeleton>
);
const clockOf = (at: string): string => new Date(at).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', timeZoneName: 'short' });
/* Of today a time says enough. */
const updatedOf = (at: string, today: string): string => (dayOf(new Date(at)) === today ? clockOf(at) : new Date(at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }));

export function WorkspaceOverview({ contract, deps, link }: { readonly contract: WorkspaceContract; readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const may = (id: string): boolean => capabilityOf(contract, id)?.state === 'available';
  const can = { assets: may('workspace.assets'), integrations: may('management.integrations'), code: may('security.code'), findings: may('workspace.findings'), activity: may('workspace.activity'),
    sites: may('workspace.sites') };
  const today = dayOf(new Date());
  const { view, change, open, back } = useView(today);
  const mayList = can.assets || can.integrations;
  const { again, ...held } = useHeld(send, can.findings ? posturePath(view) : null, takePosture);
  const { again: listAgain, ...listed } = useHeld(send, mayList ? OVERVIEW_PATH : null, takeOverview);
  const { again: tellAgain, ...recent } = useHeld(send, can.activity ? ACTIVITY_PATH : null, takeActivity);
  const { again: sitesAgain, ...named } = useHeld(send, can.sites ? SITES_PATH : null, takeSites);
  const { again: watchesAgain, ...watched } = useHeld(send, can.code ? WATCHES_PATH : null, takeWatches);
  const [activity, sites] = [readOf(can.activity, recent), readOf(can.sites, named)];
  const sv = ready(readOf(mayList, listed));
  /* The service knows an account by its connection, which the list of repositories names. One that was connected anew has its old connection too, of which no repository is counted. */
  const connectionId = view.account === null ? null : sv?.repositories.find(one => isInUse(one) && isOfAccount(view, one.fullName))?.connectionId ?? null;
  const isAskable = can.findings && (view.account === null || connectionId !== null);
  const { again: pastAgain, ...past } = useHeld(send, isAskable ? trendsPath(view, today, Intl.DateTimeFormat().resolvedOptions().timeZone, connectionId) : null, takeTrends);
  const readAll = useCallback((): void => { [again, listAgain, tellAgain, sitesAgain, pastAgain, watchesAgain].forEach(read => read()); }, [again, listAgain, tellAgain, sitesAgain, pastAgain, watchesAgain]);
  /* What was recorded is told by the latest records; what else it may have changed goes by what it is about. How often it was told is what asking again begins anew by. */
  const [told, setTold] = useState(0);
  const soon = useSoon(stages => {
    setTold(count => count + 1);
    tellAgain();
    if (stages.has(OF_SITES)) sitesAgain();
    if (!stages.size || [...stages].some(stage => stage !== OF_SITES)) [again, listAgain, pastAgain, watchesAgain].forEach(read => read());
  });
  useReturn(held, readAll);
  useOnceMore(held, again);
  useOnceMore(past, pastAgain);
  /* Followed from where the first read of the activity left off, so that nothing recorded since is missed and nothing is read twice for it. */
  const [from, setFrom] = useState<string | null>(null);
  const cursor = ready(activity)?.liveCursor ?? null;
  useEffect(() => { setFrom(now => now ?? cursor); }, [cursor]);
  useLiveActivity(from && contract.workspace.id, from, { onEvents: events => soon(events.map(event => event.stage)), onStale: () => { setFrom(null); readAll(); } });
  /* A notice that goes when its read succeeds leaves the reader at the button that reads again. */
  const button = useRef<HTMLButtonElement>(null);
  const goOn = (): void => button.current?.focus();

  /* An answer about another repository stays, dimmed and with its own links, while the one asked for is on its way; when that one is refused, it goes. */
  const value = ready(held.read);
  const isNow = value !== null && value.assetId === view.assetId;
  const posture = value && (isNow || !held.failed) ? value : null;
  const isWaiting = can.findings && !isNow && !held.failed && held.read.kind !== 'failed';
  const busy = can.findings && (held.busy || isWaiting);
  const refused = !posture && (held.failed ?? (held.read.kind === 'failed' ? held.read.said : null));
  const shown = useMemo(() => {
    if (!posture) return null;
    const of = { ...view, assetId: posture.assetId };
    const own = ofAccount(posture, of);
    const now = new Date(posture.asOf);
    /* A table has a column for each severity, so its counts are of all of them, and lead to lists of each. */
    return { view: of, posture: ofKind(own, of), rows: postureRows(own, now), counted: postureRows(ofKind(own, { severities: [], verdict: of.verdict }), now) };
  }, [posture, view]);
  const isDue = useMemo(() => value !== null && isAwaiting(value, postureRows(value, new Date(value.asOf))), [value]);
  /* A read that failed is not asked for again by this: that is once more (above), and then the reader's to ask. */
  useAskAgain(isDue && !held.busy && !held.failed, `${told} ${searchOf(view)}`, again);

  const trends = ready(past.read);
  const history = useMemo(() => trends && historyOf(trends, today), [trends, today]);
  const isOfView = history !== null && isHistoryOf(history, { ...datesOf(view, today), assetId: view.assetId, connectionId });
  const isPastFailed = past.failed !== null || past.read.kind === 'failed';
  const kept = history && isAskable && (isOfView || !isPastFailed) ? history : null;
  const pastSaid = isAskable ? past.failed ?? (past.read.kind === 'failed' ? past.read.said : null) : 'The connection of this account is not known here.';

  /* The steps are the whole workspace's: they are taken from an answer about all of it. */
  const rows = useMemo(() => (value && value.assetId === null ? postureRows(value, new Date(value.asOf)) : null), [value]);
  const counted = useMemo(() => {
    if (!value || !rows) return null;
    const figures = openFigures(value);
    return { scanned: rows.filter(one => one.result).length, open: figures.open, decided: figures.decided };
  }, [value, rows]);
  const steps = nextSteps({ open: can, overview: sv, rows, counted, sites: ready(sites) });
  const failed = notRead([['Findings', refused || null], ['Connected assets', whyNot(listed)], ['Recent activity', whyNot(recent)], ['Domains & sites', whyNot(named)]]);
  const choices = useMemo((): readonly Choice[] => {
    const all = [...(sv?.repositories.filter(isInUse) ?? []), ...(value?.assets ?? [])];
    return [...new Map(all.map(({ assetId, fullName }) => [assetId, { assetId, fullName }])).values()].sort((a, b) => a.fullName.localeCompare(b.fullName));
  }, [sv, value]);
  const watches = useMemo(() => { const read = ready(watched.read); return read && new Map(read.watches.map(one => [one.assetId, one])); }, [watched.read]);
  const isWhole = view.assetId === null && view.account === null;
  /* Until something has been read, the way there comes first. */
  const isNew = isWhole && (!can.findings || (counted !== null && counted.scanned === 0));
  /* What comes later on the page is drawn once what comes first is, so that nothing moves under a reader. */
  const isSettled = !can.findings || held.read.kind !== 'loading';

  const [part, setPart] = useState<CoveragePart | null>(null);
  const showPart = (next: CoveragePart): void => { setPart(next); document.getElementById('wsReposTitle')?.focus(); };
  const backButton = useRef<HTMLButtonElement>(null);
  /* Whoever opened days in the chart goes on at the way back; the chart itself is of those days then. */
  const [isOpened, setIsOpened] = useState(isOpenedStep);
  useEffect(() => { if (isOpened && view.dates) backButton.current?.focus({ preventScroll: true }); }, [isOpened, view.dates]);
  const onDates = (dates: NonNullable<OverviewView['dates']>): void => { open({ ...view, dates }); setIsOpened(true); };
  const goBack = (): void => { setIsOpened(false); back(); button.current?.focus({ preventScroll: true }); };

  const panel = shown && { posture: shown.posture, view: shown.view, rows: shown.rows, history: kept, named: namedNow(shown.posture, view, isOfView ? history : null, today), link };
  const hasResult = shown?.rows.some(one => one.result) ?? false;
  return (
    <div className="ws-overview" aria-busy={busy || undefined}>
      {can.findings ? (
        <>
          <AtTitle>
            <p className="ws-row-meta" role="status">
              {busy ? 'Refreshing…' : null}{!busy && posture ? <>Last updated <time dateTime={posture.asOf}>{updatedOf(posture.asOf, today)}</time></> : null}{busy || posture ? null : 'Not loaded'}
            </p>
            <button ref={button} type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={busy || undefined} onClick={() => { if (!busy) readAll(); }}>Refresh</button>
          </AtTitle>
          {/* Where nothing was read yet there is nothing to narrow. */}
          {isNew ? null : <OverviewBar view={view} today={today} repositories={choices} onChange={change} onBack={isOpened && view.dates ? goBack : null} backButton={backButton} />}
        </>
      ) : null}
      {isSettled && !isNew ? <StepsLine steps={steps} link={link} /> : null}
      {held.failed && posture ? <LeavesFocus to={goOn}><Callout tone="serious" alert><p className="ws-text">Refresh failed. Showing data of {updatedOf(posture.asOf, today)}. {held.failed}</p></Callout></LeavesFocus> : null}
      {failed ? <LeavesFocus to={goOn}><Failed said={failed} retry={readAll} busy={held.busy || listed.busy || recent.busy || named.busy} /></LeavesFocus> : null}
      {can.findings && held.read.kind === 'loading' ? <Waiting /> : null}
      {isSettled && isNew ? <LeavesFocus to={goOn}><Steps steps={steps} link={link} /></LeavesFocus> : null}
      {panel && shown && !hasResult ? (
        <Panel id="wsOverviewPostureTitle" title="Findings summary">
          <p className="ws-text">{panel.posture.assets.some(one => one.latestSucceeded) ? 'No repository that is selected and listed now has a result, so there is no figure to show. Earlier results are kept and not counted.'
            : 'Nothing has been read here yet, so there is no figure to show. That is not a clean result.'}</p>
        </Panel>
      ) : null}
      {panel && shown && hasResult ? (
        <LeavesFocus to={goOn}>
          <div className="ws-figures" data-old={isNow ? undefined : ''}>
            <Kpis {...panel} today={today} />
            <div className="ws-grid">
              <LifecyclePanel posture={panel.posture} view={panel.view} history={kept} isBusy={kept !== null && !isOfView} said={isPastFailed || !isAskable ? pastSaid : null} retry={pastAgain} onDates={onDates} />
              <ActionsPanel {...panel} />
              <SeverityPanel {...panel} /><CoveragePanel {...panel} onPart={showPart} /><AdvisoryPanel {...panel} />
              <AssurancePanel {...panel} /><MonitoringPanel {...panel} />
            </div>
          </div>
        </LeavesFocus>
      ) : null}
      {panel && shown?.rows.length ? <RepositoryPanel {...panel} rows={shown.counted} watches={shown.posture.looks ? watches : null} part={part} onAllParts={() => setPart(null)} /> : null}
      {/* Where only sites are served, their figures are the first page: no panel about findings nobody here can have. */}
      {!can.findings && !can.sites ? (
        <Panel id="wsOverviewPostureTitle" title="Findings summary">
          <p className="ws-text ws-muted">Findings are not available in this workspace. Nothing has been checked here, which is not a clean result.</p>
        </Panel>
      ) : null}
      {isSettled ? (
        <div className="ws-grid ws-grid-halves">
          {isWhole && sites?.kind === 'ready' ? <SitesPanel list={sites.value} link={link} /> : null}
          {activity?.kind === 'ready' ? <RecentPanel activity={activity.value} view={view} now={posture?.asOf ?? new Date().toISOString()} link={link} /> : null}
        </div>
      ) : null}
    </div>
  );
}
