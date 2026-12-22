/*
 * The workspace's Overview (NX-6): security posture first -- what is open, by severity, out of what was scanned, and
 * how much of the selected code was read, each repository counted once by where its latest scan left it -- then the
 * next steps, each one's state from the workspace's own data, open findings by repository, each repository's latest
 * scan and the latest activity. Where each repository stands is the per-asset assessment the findings answer carries:
 * one request, not one per repository. What the figures mean is workspace-overview.ts's and the models it reads; this
 * draws them.
 *
 * Each part reads only what its page may show: a part whose capability is not available here says so once and asks
 * nothing. Nothing is shown as clean that was not read in full, and no figure is given without what it is out of.
 */
import { useEffect, useMemo, useState } from 'react';
import type { ReactElement } from 'react';

import type { WorkspaceContract } from '../../../../../packages/contracts/src/workspace-contract.ts';
import { capabilityOf } from '../../account/workspace-routes.ts';
import { OVERVIEW_PATH, readOverview } from '../assets/assets-model.ts';
import type { Overview } from '../assets/assets-model.ts';
import { Failed, Meter, Reading, Stat, StatusMark, When, formatInstant, loaded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { SEVERITIES, meterOf, severityLabel, shortCommit } from '../code-security/scan-model.ts';
import { assetCoverageWord, assetStatusLook, findingsPath, readCurrentStanding, staleLine } from '../code-security/standing-model.ts';
import type { Standing } from '../code-security/standing-model.ts';
import type { ScanState } from '../code-security/scan-model.ts';
import { Posture, SeverityMark } from '../code-security/FindingsPage.tsx';
import { CoverageSplit, RepoName } from '../code-security/AssetCoverage.tsx';
import { lapseOf, scanLook, scanSentence, stateLabel } from '../code-security/scan-model.ts';
import { ACTIVITY_PATH, actorLabel, decisionLabel, decisionLook, readActivity, reasonLabel, stageLabel, withKeys } from '../activity/activity-model.ts';
import type { Activity } from '../activity/activity-model.ts';
import { SITES_PAGE, SITES_PATH, readSiteList } from '../sites/sites-model.ts';
import type { SiteList } from '../sites/sites-model.ts';
import { RECENT_EVENTS, advisoryCounts, coverageCounts, nextSteps, recentScans, repositoryRows, siteFigures, siteSentence, stepsDone } from './workspace-overview.ts';
import type { AdvisoryCounts, CoverageCounts, NextStep, RecentScan, RepositoryRow, StepState } from './workspace-overview.ts';

export { RepoName };

/* One answer read into a value; asked again when `again` moves, and not at all for a null path. */
function useRead<T>(send: Send, path: string | null, read: (body: unknown) => T | null, unreadable: string, again = 0): Loaded<T> | null {
  const [value, setValue] = useState<Loaded<T> | null>(null);
  useEffect(() => {
    if (!path) { setValue(null); return undefined; }
    let live = true;
    setValue(now => now ?? { kind: 'loading' });
    void (async () => {
      const answer = await send('GET', path);
      if (live) setValue(loaded(answer, read, unreadable));
    })();
    return () => { live = false; };
  }, [send, path, read, unreadable, again]);
  return value;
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

/* Of the repositories with a result; in part and not at all, when any, so the meter's gap is named. */
function advisoryDetail(advisories: AdvisoryCounts): string {
  const rest = [advisories.incomplete ? `${advisories.incomplete} in part` : '', advisories.notChecked ? `${advisories.notChecked} not checked` : ''].filter(Boolean);
  return `of ${advisories.withResult} with a result${rest.length ? `; ${rest.join(', ')}` : ''}`;
}

function CoverageBand({ counts, rows }: { readonly counts: CoverageCounts; readonly rows: readonly RepositoryRow[] }): ReactElement {
  const advisories = advisoryCounts(rows);
  return (
    <div className="ws-coverage-block">
      <dl className="ws-stats ws-coverage-band">
        <Stat label="Selected" detail={counts.listed === null ? 'listed count not read' : `of ${counts.listed} listed`}>
          {counts.selected}{counts.listed === null ? null : <Meter ratio={meterOf(counts.selected, counts.listed)} />}
        </Stat>
        <Stat label="With a result" detail={`of ${counts.selected} selected`}>{counts.scanned}<Meter ratio={meterOf(counts.scanned, counts.selected)} /></Stat>
        <Stat label="Read in full" detail={`of ${counts.selected} selected, at the latest scan`}>{counts.complete}<Meter ratio={meterOf(counts.complete, counts.selected)} /></Stat>
        <Stat label="Not current" detail="a newer scan did not finish, or the result is old">{counts.stale}</Stat>
        <Stat label="Advisories checked in full" detail={advisoryDetail(advisories)}>
          {advisories.checked}<Meter ratio={meterOf(advisories.checked, advisories.withResult)} />
        </Stat>
      </dl>
      <CoverageSplit rows={rows} />
    </div>
  );
}

/* Open counts by severity in a row of a table; a repository with no finished scan has no counts, not noughts. */
function Counts({ row }: { readonly row: RepositoryRow }): ReactElement {
  if (!row.open) return <td colSpan={SEVERITIES.length + 1} className="ws-muted">No result, nothing counted</td>;
  const open = row.open;
  return (
    <>
      {SEVERITIES.map(severity => <td key={severity} className="ws-num"><SeverityMark severity={severity} zero={open[severity] === 0}>{open[severity]}</SeverityMark></td>)}
      <td className="ws-num"><b>{row.openTotal}</b></td>
    </>
  );
}

function RepositoryTable({ rows, link }: { readonly rows: readonly RepositoryRow[]; readonly link: PageLinkOf }): ReactElement {
  return (
    <section className="ws-card" aria-labelledby="wsReposTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsReposTitle">Open findings by repository</h2>
        {link('/workspace/assets', 'All assets')}
      </div>
      <table className="ws-table ws-only-wide">
        <caption className="ws-sr">Open findings at each selected repository's latest result, and where its latest scan stands</caption>
        <thead>
          <tr>
            <th scope="col">Repository</th><th scope="col">Latest scan</th>
            {SEVERITIES.map(severity => <th key={severity} scope="col" className="ws-num">{severityLabel(severity)}</th>)}
            <th scope="col" className="ws-num">Open</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(row => (
            <tr key={row.assetId}>
              <th scope="row"><RepoName name={row.fullName} /></th>
              <td><span className="ws-cell-stack"><StatusMark look={assetStatusLook(row.status)}>{assetCoverageWord(row.status)}</StatusMark>
                {row.latest ? <span className="ws-row-meta"><When at={row.latest.requestedAt} /></span> : null}
                {row.stale.length ? <span className="ws-row-meta ws-stale">{staleLine(row.stale, 'Counted from an earlier scan')}</span> : null}</span></td>
              <Counts row={row} />
            </tr>
          ))}
        </tbody>
      </table>
      <ul className="ws-cards ws-only-narrow" aria-label="Open findings by repository">
        {rows.map(row => (
          <li key={row.assetId} className="ws-mini">
            <p className="ws-row-title"><RepoName name={row.fullName} /></p>
            <p className="ws-row-meta"><StatusMark look={assetStatusLook(row.status)}>{assetCoverageWord(row.status)}</StatusMark>
              {row.latest ? <> · <When at={row.latest.requestedAt} /></> : null}</p>
            {row.stale.length ? <p className="ws-row-meta ws-stale">{staleLine(row.stale, 'Counted from an earlier scan')}</p> : null}
            {row.open ? (
              <p className="ws-mini-counts">
                <b>{row.openTotal} open</b>
                {/* The card has no column heads, so each count says its severity to a screen reader; the shape says it to the eye. */}
                {SEVERITIES.map(severity => (
                  <SeverityMark key={severity} severity={severity} zero={row.open?.[severity] === 0}>
                    {row.open?.[severity]}<span className="ws-sr"> {severityLabel(severity).toLowerCase()}</span>
                  </SeverityMark>
                ))}
              </p>
            ) : <p className="ws-row-meta">No result, so nothing is counted.</p>}
          </li>
        ))}
      </ul>
    </section>
  );
}

const findingsWord = (scan: { readonly state: ScanState; readonly findingCount: number | null }): string => {
  if (scan.findingCount === null) return scan.state === 'queued' || scan.state === 'running' ? 'no result yet' : 'no result';
  return `${scan.findingCount} ${scan.findingCount === 1 ? 'finding' : 'findings'}`;
};

function RecentScans({ scans, link }: { readonly scans: readonly RecentScan[]; readonly link: PageLinkOf }): ReactElement {
  return (
    <section className="ws-card" aria-labelledby="wsRecentScansTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsRecentScansTitle">Recent scans</h2>
        {link('/workspace/security/code/scans', 'Scan history')}
      </div>
      <p className="ws-card-meta">Each repository's latest scan.</p>
      {scans.length ? (
        <ul className="ws-feed">
          {scans.map(({ scan, fullName }) => (
            <li key={scan.scanId} className="ws-feed-item">
              <span className="ws-feed-main">
                <span className="ws-feed-line"><StatusMark look={scanLook(scan.state)}>{stateLabel(scan.state)}</StatusMark><RepoName name={fullName} /></span>
                <span className="ws-row-meta"><span className="ws-mono">{shortCommit(scan.commit)}</span> · {findingsWord(scan)}
                  {scan.attempts > 1 ? ` · attempt ${scan.attempts} of ${scan.maxAttempts}` : ''}{lapseOf(scan) ? ` · ${scanSentence(scan, formatInstant)}` : ''}</span>
              </span>
              <span className="ws-feed-when"><When at={scan.requestedAt} /></span>
            </li>
          ))}
        </ul>
      ) : <p className="ws-text ws-muted">No scan has been requested yet.</p>}
    </section>
  );
}

function RecentActivity({ activity, link }: { readonly activity: Activity; readonly link: PageLinkOf }): ReactElement {
  const events = withKeys(activity.events).slice(0, RECENT_EVENTS);
  return (
    <section className="ws-card" aria-labelledby="wsRecentActivityTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsRecentActivityTitle">Recent activity</h2>
        {link('/workspace/activity', 'All activity')}
      </div>
      {events.length ? (
        <ul className="ws-feed">
          {events.map(event => (
            <li key={event.key} className="ws-feed-item">
              <span className="ws-feed-main">
                <span className="ws-feed-line"><StatusMark look={decisionLook(event.decision)}>{decisionLabel(event.decision)}</StatusMark><span>{stageLabel(event.stage)}: {reasonLabel(event.reason)}</span></span>
                <span className="ws-row-meta">{actorLabel(event.actor)}{event.fullName ? <> · <span className="ws-mono">{event.fullName}</span></> : null}</span>
              </span>
              <span className="ws-feed-when"><When at={event.at} /></span>
            </li>
          ))}
        </ul>
      ) : <p className="ws-text ws-muted">Nothing has been recorded yet.</p>}
    </section>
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

const READ_FAILED = 'could not be read';

export function WorkspaceOverview({ contract, deps, link }: { readonly contract: WorkspaceContract; readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const open = (id: string): boolean => capabilityOf(contract, id)?.state === 'available';
  const can = { assets: open('workspace.assets'), integrations: open('management.integrations'), code: open('security.code'), findings: open('workspace.findings'), activity: open('workspace.activity'),
    sites: open('workspace.sites') };
  const [again, setAgain] = useState(0);
  const overview = useRead<Overview>(send, can.assets || can.integrations ? OVERVIEW_PATH : null, readOverview, `The connected assets ${READ_FAILED}.`, again);
  const standing = useRead<Standing>(send, can.findings ? findingsPath() : null, readCurrentStanding, `The findings ${READ_FAILED}.`, again);
  const activity = useRead<Activity>(send, can.activity ? ACTIVITY_PATH : null, readActivity, `The activity ${READ_FAILED}.`, again);
  const sites = useRead<SiteList>(send, can.sites ? SITES_PATH : null, readSiteList, `The domains and sites ${READ_FAILED}.`, again);
  const ready = <T,>(value: Loaded<T> | null): T | null => (value?.kind === 'ready' ? value.value : null);
  const value = ready(standing);
  const sv = ready(overview);
  const rows = useMemo(() => (value ? repositoryRows(value, new Date()) : null), [value]);
  const steps = nextSteps({ open: can, overview: sv, rows, standing: value, sites: ready(sites) });
  const failed = [overview, standing, activity, sites].find((one): one is Extract<Loaded<unknown>, { kind: 'failed' }> => one?.kind === 'failed');
  const scans = rows ? recentScans(rows) : [];

  return (
    <div className="ws-overview">
      {failed ? <Failed said={failed.said} retry={() => setAgain(n => n + 1)} /> : null}
      {/* Where only sites are served, their figures are the posture: no card about findings nobody here can have. */}
      {can.findings || !can.sites ? (
        <section className="ws-card ws-posture" aria-labelledby="wsOverviewPostureTitle">
          <div className="ws-card-head">
            <h2 className="ws-card-title" id="wsOverviewPostureTitle">Security posture</h2>
            {can.findings ? link('/workspace/findings', 'Open Findings') : null}
          </div>
          {!can.findings ? <p className="ws-text ws-muted">Findings are not available in this workspace, so there is no posture to show. Nothing has been checked here, which is not a clean result.</p> : null}
          {can.findings && standing?.kind === 'loading' ? <Reading what="Reading the workspace's findings…" /> : null}
          {value ? <Posture standing={value} link={link} /> : null}
          {/* With nothing selected there is nothing to count coverage of: no row of noughts. */}
          {value && rows && rows.length ? <CoverageBand counts={coverageCounts(sv, value, new Date())} rows={rows} /> : null}
        </section>
      ) : null}
      {sites?.kind === 'loading' ? <Reading what="Reading the workspace's domains and sites…" /> : null}
      {sites?.kind === 'ready' ? <SitePosture list={sites.value} link={link} /> : null}
      <div className="ws-overview-mid" data-single={rows && rows.length ? undefined : 'true'}>
        <Steps steps={steps} link={link} />
        {rows && rows.length ? <RepositoryTable rows={rows} link={link} /> : null}
      </div>
      <div className="ws-overview-pair">
        {can.code && rows ? <RecentScans scans={scans} link={link} /> : null}
        {activity?.kind === 'ready' ? <RecentActivity activity={activity.value} link={link} /> : null}
      </div>
    </div>
  );
}
