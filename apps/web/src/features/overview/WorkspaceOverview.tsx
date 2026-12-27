/*
 * The workspace's Overview (NX-6, NX-8): where security stands, what to look at first and what changed, then what is
 * known of packages, earlier results and automatic scans, each repository, the domains and sites apart from them, the
 * next steps, and the latest changes on record. What stands and what changed are one answer of the service, of one
 * moment (posture-model.ts, drawn by OverviewFigures.tsx), over the days and of the repository that the address names.
 *
 * Each part reads only what its page may show: a part whose capability is not available here says so once and asks
 * nothing. Nothing is shown as clean that was not read in full, and no figure is given without what it is out of. The page
 * reads again when the service records something, and says of which moment it is.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactElement } from 'react';

import type { WorkspaceContract } from '../../../../../packages/contracts/src/workspace-contract.ts';
import { capabilityOf } from '../../account/workspace-routes.ts';
import { OVERVIEW_PATH, readOverview } from '../assets/assets-model.ts';
import type { Answer, Overview } from '../assets/assets-model.ts';
import { Failed, LeavesFocus, Meter, Reading, Stat, StatusMark, When, loaded, useHeld, useReturn, useSend } from '../assets/AssetPages.tsx';
import type { Held, Loaded, PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import { meterOf } from '../code-security/scan-model.ts';
import { useAskAgain } from '../code-security/use-ask-again.ts';
import {
  ACTIVITY_PATH, NO_FACETS, actorLabel, decisionLabel, decisionLook, eventLink, isStep, readActivity, reasonLabel, stageLabel, viewAddress, withKeys
} from '../activity/activity-model.ts';
import type { Activity } from '../activity/activity-model.ts';
import { useLiveActivity } from '../activity/use-live-activity.ts';
import { SITES_PAGE, SITES_PATH, readSiteList } from '../sites/sites-model.ts';
import type { SiteList } from '../sites/sites-model.ts';
import { AdvisoryCard, AsOf, AssuranceCard, Card, ChangeCard, FollowedCard, HowCounted, LookCard, PostureCard, RepositoryCard, ViewBar } from './OverviewFigures.tsx';
import type { Choice } from './OverviewFigures.tsx';
import { isAwaiting, isOf, openFigures, posturePath, postureRows, readPosture, viewOf, viewSearch } from './posture-model.ts';
import type { Posture, View } from './posture-model.ts';
import { nextSteps, siteFigures, siteSentence, stepsDone } from './workspace-overview.ts';
import type { NextStep, StepState } from './workspace-overview.ts';

/* An answer that is asked for only where its page may show it; none is where it may not. */
const readOf = <T,>(may: boolean, held: Held<T>): Loaded<T> | null => (may ? held.read : null);
/* Why a part could not be read; where an earlier read of it is still shown, that is said too. */
function whyNot<T>({ failed, read }: Held<T>): string | null {
  if (failed) return `${failed} What is shown of it is from the read before.`;
  return read.kind === 'failed' ? read.said : null;
}

/* Each of these parts that could not be read, by its name and with why: one that is told of alone would hide the others. */
function notRead(parts: readonly (readonly [string, Held<unknown>])[]): string | null {
  const said = parts.flatMap(([name, held]) => { const why = whyNot(held); return why ? [`${name}: ${why}`] : []; });
  return said.length ? said.join(' ') : null;
}

/* Some time from `ms` to twice as long. What changes for many workspaces at once is told to all of their pages at once, and these are not all to ask in the same moment. */
const spread = (ms: number): number => Math.round(ms * (1 + Math.random()));
/* What is recorded comes in bursts, as a scan's steps do: one read, a moment after the first of them, is of them all. It is told of which stages they were. */
const SOON_MS = 1_500;
function useSoon(run: (stages: ReadonlySet<string>) => void): (stages: readonly string[]) => void {
  const timer = useRef<number | null>(null);
  const heard = useRef(new Set<string>());
  const latest = useRef(run);
  useEffect(() => { latest.current = run; });
  useEffect(() => () => { if (timer.current !== null) window.clearTimeout(timer.current); }, []);
  return useCallback(stages => {
    stages.forEach(stage => heard.current.add(stage));
    timer.current ??= window.setTimeout(() => {
      const all = heard.current;
      timer.current = null;
      heard.current = new Set();
      latest.current(all);
    }, spread(SOON_MS));
  }, []);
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

function Steps({ steps, link }: { readonly steps: readonly NextStep[]; readonly link: PageLinkOf }): ReactElement {
  return (
    <section className="ws-card ws-next" aria-labelledby="wsNextTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsNextTitle">Next steps</h2>
        <p className="ws-card-meta">{stepsDone(steps)}</p>
      </div>
      <StepList steps={steps} action={one => (one.to && one.state !== 'upcoming' ? <div className="ws-stepper-action">{link(one.to, one.action)}</div> : null)} />
    </section>
  );
}
const STEP_WORDS: Readonly<Record<StepState, string>> = Object.freeze({
  done: 'done', current: 'the next to take', upcoming: 'to come', attention: 'needs attention', unavailable: 'not offered here', unknown: 'not known'
});

/* The latest records that say what came of something: what was refused, decided, published or changed. Each step on the way is on the Activity page. */
const RECENT_EVENTS = 6;
function RecentChanges({ activity, assetId, link }: { readonly activity: Activity; readonly assetId: string | null; readonly link: PageLinkOf }): ReactElement {
  const own = activity.events.filter(event => assetId === null || event.assetId === assetId);
  const events = withKeys(own.filter(event => !isStep(event)).slice(0, RECENT_EVENTS));
  const all = link(`/workspace/activity${viewAddress({ facets: { ...NO_FACETS, assetId }, scanId: null, everything: false })}`, 'All activity');
  return (
    <Card id="wsRecentActivityTitle" title="Recent changes" to={all}>
      {events.length ? (
        <ul className="ws-feed">
          {events.map(event => {
            const to = eventLink(event);
            return (
              <li key={event.key} className="ws-feed-item">
                <span className="ws-feed-main">
                  <span className="ws-feed-line"><StatusMark look={decisionLook(event.decision)}>{decisionLabel(event.decision)}</StatusMark><span>{stageLabel(event.stage)}: {reasonLabel(event.reason)}</span></span>
                  <span className="ws-row-meta">
                    {actorLabel(event.actor)}{event.fullName ? <> · <span className="ws-mono">{event.fullName}</span></> : null}
                    {to ? <> · {link(to.to, to.text, `${to.text}: ${stageLabel(event.stage)}, ${reasonLabel(event.reason)}${event.fullName ? `, ${event.fullName}` : ''}`)}</> : null}
                  </span>
                </span>
                <span className="ws-feed-when"><When at={event.at} /></span>
              </li>
            );
          })}
        </ul>
      ) : <p className="ws-text ws-muted">{activity.events.length ? `None among the latest ${activity.events.length} records.` : 'Nothing has been recorded yet.'}</p>}
    </Card>
  );
}

/* The workspace's names and what their approved checks showed: figures out of what they could be, and what they do not say. */
function SitePosture({ list, link }: { readonly list: SiteList; readonly link: PageLinkOf }): ReactElement {
  const figures = siteFigures(list);
  const found = figures.findings.high + figures.findings.medium + figures.findings.low;
  return (
    <section className="ws-card ws-site-posture" aria-labelledby="wsOverviewSitesTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsOverviewSitesTitle">Domains &amp; sites</h2>
        {link(SITES_PAGE, 'Open Domains & sites')}
      </div>
      {figures.names ? (
        <>
          <dl className="ws-stats">
            <Stat label="Names proven" detail={`of ${figures.names} registered`}>{figures.proven}<Meter ratio={meterOf(figures.proven, figures.names)} /></Stat>
            <Stat label="Checks current" detail={`of ${figures.approved} approved`}>{figures.current}<Meter ratio={meterOf(figures.current, figures.approved)} /></Stat>
            <Stat label="Open findings" detail={`${figures.findings.high} high, ${figures.findings.medium} medium, ${figures.findings.low} low`}>{found}</Stat>
          </dl>
          <p className="ws-text ws-muted">{siteSentence(figures, list.checks)}</p>
        </>
      ) : <p className="ws-text ws-muted">No domain or site is registered in this workspace.</p>}
    </section>
  );
}

/* Said after the name of the part that it is of. */
const UNREADABLE = 'The answer could not be read.';
const takePosture = (answer: Answer | null): Loaded<Posture> => loaded(answer, readPosture, 'The workspace\'s posture could not be read, so nothing is shown.');
const takeOverview = (answer: Answer | null): Loaded<Overview> => loaded(answer, readOverview, UNREADABLE);
const takeActivity = (answer: Answer | null): Loaded<Activity> => loaded(answer, readActivity, UNREADABLE);
const takeSites = (answer: Answer | null): Loaded<SiteList> => loaded(answer, readSiteList, UNREADABLE);
const ready = <T,>(value: Loaded<T> | null): T | null => (value?.kind === 'ready' ? value.value : null);
/* The records about domains and sites: they move no figure of the repositories. */
const OF_SITES = 'site';

/* The view as the address has it, kept there without adding to history: a reload, a bookmark or a link opens the same. */
function useView(): readonly [View, (view: View) => void] {
  const [view, setView] = useState(() => viewOf(window.location.search));
  const change = useCallback((next: View): void => {
    window.history.replaceState(window.history.state, '', `${window.location.pathname}${viewSearch(next)}`);
    setView(next);
  }, []);
  return [view, change];
}

/*
 * The figures of one answer: where it stands, what to look at first, what changed, and what else is known. While no
 * repository has a result there is nothing to look at, to compare or to rely on, and only that is said. Where a later
 * answer turns the one into the other, `goOn` says where the focus goes on.
 */
function Figures({ posture, view, link, goOn }: { readonly posture: Posture; readonly view: View; readonly link: PageLinkOf; readonly goOn: () => void }): ReactElement {
  const rows = useMemo(() => postureRows(posture, new Date(posture.asOf)), [posture]);
  const part = { posture, view, rows, link };
  if (!rows.some(one => one.result)) {
    return <LeavesFocus key="none" to={goOn}><PostureCard {...part} />{rows.length ? <RepositoryCard posture={posture} rows={rows} link={link} /> : null}</LeavesFocus>;
  }
  return (
    <LeavesFocus key="figures" to={goOn}>
      <div className="ws-overview-first">
        <PostureCard {...part} />
        <LookCard {...part} />
        <ChangeCard posture={posture} view={view} link={link} />
      </div>
      <div className="ws-overview-known">
        <AdvisoryCard {...part} />
        <AssuranceCard posture={posture} view={view} link={link} />
        <FollowedCard {...part} />
      </div>
      <RepositoryCard posture={posture} rows={rows} link={link} />
    </LeavesFocus>
  );
}

export function WorkspaceOverview({ contract, deps, link }: { readonly contract: WorkspaceContract; readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const open = (id: string): boolean => capabilityOf(contract, id)?.state === 'available';
  const can = { assets: open('workspace.assets'), integrations: open('management.integrations'), code: open('security.code'), findings: open('workspace.findings'), activity: open('workspace.activity'),
    sites: open('workspace.sites') };
  const [view, setView] = useView();
  const mayList = can.assets || can.integrations;
  const { again, ...held } = useHeld(send, can.findings ? posturePath(view) : null, takePosture);
  const { again: listAgain, ...listed } = useHeld(send, mayList ? OVERVIEW_PATH : null, takeOverview);
  const { again: tellAgain, ...recent } = useHeld(send, can.activity ? ACTIVITY_PATH : null, takeActivity);
  const { again: sitesAgain, ...named } = useHeld(send, can.sites ? SITES_PATH : null, takeSites);
  const [overview, activity, sites] = [readOf(mayList, listed), readOf(can.activity, recent), readOf(can.sites, named)];
  const readAll = useCallback((): void => { [again, listAgain, tellAgain, sitesAgain].forEach(read => read()); }, [again, listAgain, tellAgain, sitesAgain]);
  /* What was recorded is told by the latest records; what else it may have changed goes by what it is about. How often it was told is what asking again begins anew by. */
  const [told, setTold] = useState(0);
  const soon = useSoon(stages => {
    setTold(count => count + 1);
    tellAgain();
    if (stages.has(OF_SITES)) sitesAgain();
    if (!stages.size || [...stages].some(stage => stage !== OF_SITES)) { again(); listAgain(); }
  });
  useReturn(held, readAll);
  useOnceMore(held, again);
  /* Followed from where the first read of the activity left off, so that nothing recorded since is missed and nothing is read twice for it. */
  const [from, setFrom] = useState<string | null>(null);
  const cursor = ready(activity)?.liveCursor ?? null;
  useEffect(() => { setFrom(now => now ?? cursor); }, [cursor]);
  useLiveActivity(from && contract.workspace.id, from, { onEvents: events => soon(events.map(event => event.stage)), onStale: () => { setFrom(null); readAll(); } });
  /* A notice that goes when its read succeeds leaves the reader at the button that reads again. */
  const button = useRef<HTMLButtonElement>(null);
  const goOn = (): void => button.current?.focus();

  const value = ready(held.read);
  const posture = value && isOf(value, view) ? value : null;
  const busy = can.findings && (held.busy || (held.read.kind === 'ready' && !posture && !held.failed));
  const refused = !posture && (held.failed ?? (held.read.kind === 'failed' ? held.read.said : null));
  const sv = ready(overview);
  const isDue = useMemo(() => posture !== null && isAwaiting(posture, postureRows(posture, new Date(posture.asOf))), [posture]);
  /* A read that failed is not asked for again by this: that is once more (above), and then the reader's to ask. */
  useAskAgain(isDue && !held.busy && !held.failed, `${told} ${viewSearch(view)}`, again);
  /* The steps are the whole workspace's: they are taken from an answer about all of it. */
  const rows = useMemo(() => (posture && !view.assetId ? postureRows(posture, new Date(posture.asOf)) : null), [posture, view.assetId]);
  const counted = useMemo(() => {
    if (!posture || !rows) return null;
    const figures = openFigures(posture);
    return { scanned: rows.filter(one => one.result).length, open: figures.open, decided: figures.decided };
  }, [posture, rows]);
  const steps = nextSteps({ open: can, overview: sv, rows, counted, sites: ready(sites) });
  const failed = notRead([['Connected assets', listed], ['Recent changes', recent], ['Domains & sites', named]]);
  const choices = useMemo((): readonly Choice[] => {
    const named = [...(sv?.repositories.filter(one => one.selected && one.presence === 'listed') ?? []), ...(value?.assets ?? [])];
    return [...new Map(named.map(({ assetId, fullName }) => [assetId, { assetId, fullName }])).values()].sort((a, b) => a.fullName.localeCompare(b.fullName));
  }, [sv, value]);
  const isWhole = view.assetId === null;
  /* Until something has been read, the way there comes first; what has nothing to show yet comes after it. */
  const isNew = isWhole && (!can.findings || (counted !== null && counted.scanned === 0));
  /* What comes later on the page is drawn once what comes first is, so that nothing moves under a reader. */
  const isSettled = !can.findings || held.read.kind !== 'loading';

  return (
    <div className="ws-overview" aria-busy={busy || undefined}>
      {can.findings ? (
        <div className="ws-overview-head">
          <ViewBar view={view} repositories={choices} onChange={setView} />
          <AsOf posture={posture} held={{ busy, failed: held.failed }} again={readAll} button={button} />
        </div>
      ) : null}
      {failed ? <LeavesFocus to={goOn}><Failed said={failed} retry={readAll} busy={listed.busy || recent.busy || named.busy} /></LeavesFocus> : null}
      {refused ? <LeavesFocus to={goOn}><Failed said={refused} retry={readAll} busy={held.busy} /></LeavesFocus> : null}
      {isSettled && isNew ? <LeavesFocus to={goOn}><Steps steps={steps} link={link} /></LeavesFocus> : null}
      {posture ? <Figures posture={posture} view={view} link={link} goOn={goOn} /> : null}
      {/* Where only sites are served, their figures are the posture: no card about findings nobody here can have. */}
      {!can.findings && !can.sites ? (
        <section className="ws-card ws-posture" aria-labelledby="wsOverviewPostureTitle">
          <div className="ws-card-head"><h2 className="ws-card-title" id="wsOverviewPostureTitle">Security posture</h2></div>
          <p className="ws-text ws-muted">Findings are not available in this workspace, so there is no posture to show. Nothing has been checked here, which is not a clean result.</p>
        </section>
      ) : null}
      {isSettled && isWhole && sites?.kind === 'loading' ? <Reading what="Reading the workspace's domains and sites…" /> : null}
      {isSettled && isWhole && sites?.kind === 'ready' ? <SitePosture list={sites.value} link={link} /> : null}
      {isSettled ? (
        <div className="ws-overview-pair">
          {isWhole && !isNew ? <Steps steps={steps} link={link} /> : null}
          {activity?.kind === 'ready' ? <RecentChanges activity={activity.value} assetId={view.assetId} link={link} /> : null}
        </div>
      ) : null}
      {posture ? <HowCounted /> : null}
    </div>
  );
}
