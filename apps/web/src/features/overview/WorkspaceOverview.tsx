/*
 * The workspace's Overview (NX-6): security posture first -- what is open, by severity, out of what was scanned, and
 * how much of the selected code was read -- then the next steps, each one's state from the workspace's own data, open
 * findings by repository, the latest scans and the latest activity. What the figures mean is workspace-overview.ts's
 * and the models it reads; this draws them.
 *
 * Each part reads only what its page may show: a part whose capability is not available here says so once and asks
 * nothing. Nothing is shown as clean that was not read in full, and no figure is given without what it is out of.
 */
import { useEffect, useMemo, useState } from 'react';
import type { ReactElement } from 'react';

import type { WorkspaceContract } from '../../../../../packages/contracts/src/workspace-contract.ts';
import { capabilityOf } from '../../account/workspace-routes.ts';
import { OVERVIEW_PATH, readOverview, selectedRepositories } from '../assets/assets-model.ts';
import type { Overview } from '../assets/assets-model.ts';
import { Failed, Meter, Reading, Stat, StatusMark, When, loaded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { SEVERITIES, meterOf, severityLabel, readScanDetail, readScans, scanLook, scanPath, scansPath, shortCommit, stateLabel } from '../code-security/scan-model.ts';
import type { Scan, ScanDetail } from '../code-security/scan-model.ts';
import { findingsPath, readStanding } from '../code-security/standing-model.ts';
import type { Standing } from '../code-security/standing-model.ts';
import { Posture, SeverityMark } from '../code-security/FindingsPage.tsx';
import { ACTIVITY_PATH, actorLabel, decisionLabel, decisionLook, readActivity, reasonLabel, stageLabel, withKeys } from '../activity/activity-model.ts';
import type { Activity } from '../activity/activity-model.ts';
import {
  OVERVIEW_REPOSITORIES, RECENT_EVENTS, coverageCounts, latestFrom, nextSteps, recentScans, repositoryRows, repositoryStateLook, repositoryStateWord
} from './workspace-overview.ts';
import type { CoverageCounts, NextStep, RepositoryRow, StepState } from './workspace-overview.ts';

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

/*
 * Each selected repository's scans, and the detail of each one's latest, for what it read. Bounded to the first
 * OVERVIEW_REPOSITORIES selected: one list and at most one detail each.
 */
function useLatest(send: Send, assetIds: readonly string[] | null): { readonly lists: ReadonlyMap<string, readonly Scan[]>; readonly details: ReadonlyMap<string, ScanDetail>; readonly done: boolean } {
  const key = assetIds ? assetIds.join(' ') : null;
  const [state, setState] = useState<{ readonly lists: ReadonlyMap<string, readonly Scan[]>; readonly details: ReadonlyMap<string, ScanDetail>; readonly done: boolean }>(
    { lists: new Map(), details: new Map(), done: false });
  useEffect(() => {
    if (key === null) return undefined;
    let live = true;
    const ids = key ? key.split(' ') : [];
    void (async () => {
      const lists = await Promise.all(ids.map(async id => {
        const answer = await send('GET', scansPath(id));
        const read = loaded(answer, readScans, '');
        return [id, read.kind === 'ready' ? read.value : []] as const;
      }));
      const latest = lists.map(([, scans]) => scans[0]).filter((one): one is Scan => one !== undefined && one.state === 'succeeded');
      const details = await Promise.all(latest.map(async scan => {
        const read = loaded(await send('GET', scanPath(scan.scanId)), readScanDetail, '');
        return read.kind === 'ready' ? [[scan.scanId, read.value] as const] : [];
      }));
      if (live) setState({ lists: new Map(lists), details: new Map(details.flat()), done: true });
    })();
    return () => { live = false; };
  }, [send, key]);
  return state;
}

const STEP_GLYPHS: Readonly<Record<StepState, string>> = Object.freeze({
  done: 'M3 8.5 6.5 12 13 4.5', attention: 'M8 3.5v5M8 11.5h.01', current: '', upcoming: '', unavailable: 'M4 8h8'
});

function Steps({ steps, link }: { readonly steps: readonly NextStep[]; readonly link: PageLinkOf }): ReactElement {
  const done = steps.filter(one => one.state === 'done').length;
  const counted = steps.filter(one => one.state !== 'unavailable').length;
  return (
    <section className="ws-card ws-next" aria-labelledby="wsNextTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsNextTitle">Next steps</h2>
        <p className="ws-card-meta">{done} of {counted} done</p>
      </div>
      <ol className="ws-stepper">
        {steps.map((one, at) => (
          <li key={one.id} className="ws-stepper-step" data-state={one.state} aria-current={one.state === 'current' ? 'step' : undefined}>
            <span className="ws-stepper-mark" aria-hidden="true">
              {STEP_GLYPHS[one.state] ? <svg viewBox="0 0 16 16" focusable="false"><path d={STEP_GLYPHS[one.state]} /></svg> : at + 1}
            </span>
            <div className="ws-stepper-body">
              <p className="ws-stepper-title">{one.title}<span className="ws-sr">{`, ${STEP_WORDS[one.state]}`}</span></p>
              <p className="ws-stepper-detail">{one.detail}</p>
              {one.to && one.state !== 'upcoming' ? <div className="ws-stepper-action">{link(one.to, one.action)}</div> : null}
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}
const STEP_WORDS: Readonly<Record<StepState, string>> = Object.freeze({
  done: 'done', current: 'the next to take', upcoming: 'to come', attention: 'needs attention', unavailable: 'not offered here'
});

function CoverageBand({ counts }: { readonly counts: CoverageCounts }): ReactElement {
  return (
    <dl className="ws-stats ws-coverage-band">
      <Stat label="Selected" detail={`of ${counts.listed} listed`}>{counts.selected}<Meter ratio={meterOf(counts.selected, counts.listed)} /></Stat>
      <Stat label="Scanned" detail={`of ${counts.selected} selected`}>{counts.scanned}<Meter ratio={meterOf(counts.scanned, counts.selected)} /></Stat>
      <Stat label="Read in full" detail={`of ${counts.scanned} scanned`}>{counts.complete}<Meter ratio={meterOf(counts.complete, counts.scanned)} /></Stat>
      <Stat label="Last scan failed" detail={counts.never ? `${counts.never} never scanned` : 'of the selected'}>{counts.failed}</Stat>
    </dl>
  );
}

/* A repository's full name, breaking only between owner and name. */
export function RepoName({ name }: { readonly name: string }): ReactElement {
  const at = name.indexOf('/');
  if (at < 0) return <span className="ws-mono ws-repo">{name}</span>;
  return <span className="ws-mono ws-repo"><span className="ws-repo-part">{name.slice(0, at + 1)}</span><span className="ws-repo-part">{name.slice(at + 1)}</span></span>;
}

/* Open counts by severity in a row of a table; a repository with no finished scan has no counts, not noughts. */
function Counts({ row }: { readonly row: RepositoryRow }): ReactElement {
  if (!row.open) return <td colSpan={SEVERITIES.length + 1} className="ws-muted">No finished scan</td>;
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
        <caption className="ws-sr">Open findings at each selected repository's latest finished scan, and where its latest scan stands</caption>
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
              <td><span className="ws-cell-stack"><StatusMark look={repositoryStateLook(row.state)}>{repositoryStateWord(row.state)}</StatusMark>
                {row.scan ? <span className="ws-row-meta"><When at={row.scan.requestedAt} /></span> : null}</span></td>
              <Counts row={row} />
            </tr>
          ))}
        </tbody>
      </table>
      <ul className="ws-cards ws-only-narrow" aria-label="Open findings by repository">
        {rows.map(row => (
          <li key={row.assetId} className="ws-mini">
            <p className="ws-row-title"><RepoName name={row.fullName} /></p>
            <p className="ws-row-meta"><StatusMark look={repositoryStateLook(row.state)}>{repositoryStateWord(row.state)}</StatusMark>
              {row.scan ? <> · <When at={row.scan.requestedAt} /></> : null}</p>
            {row.open ? (
              <p className="ws-mini-counts">
                <b>{row.openTotal} open</b>
                {SEVERITIES.map(severity => <SeverityMark key={severity} severity={severity} zero={row.open?.[severity] === 0}>{row.open?.[severity]}</SeverityMark>)}
              </p>
            ) : <p className="ws-row-meta">No finished scan, so nothing is counted.</p>}
          </li>
        ))}
      </ul>
    </section>
  );
}

function RecentScans({ scans, link }: { readonly scans: readonly Scan[]; readonly link: PageLinkOf }): ReactElement {
  return (
    <section className="ws-card" aria-labelledby="wsRecentScansTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsRecentScansTitle">Recent scans</h2>
        {link('/workspace/security/code/scans', 'Scan history')}
      </div>
      {scans.length ? (
        <ul className="ws-feed">
          {scans.map(scan => (
            <li key={scan.scanId} className="ws-feed-item">
              <span className="ws-feed-main">
                <span className="ws-feed-line"><StatusMark look={scanLook(scan.state)}>{stateLabel(scan.state)}</StatusMark><RepoName name={scan.fullName} /></span>
                <span className="ws-row-meta">{scan.commit ? <span className="ws-mono">{shortCommit(scan.commit)}</span> : 'No commit yet'}
                  {scan.findingCount === null ? ' · no result' : ` · ${scan.findingCount} ${scan.findingCount === 1 ? 'finding' : 'findings'}`}</span>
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

const READ_FAILED = 'could not be read';

export function WorkspaceOverview({ contract, deps, link }: { readonly contract: WorkspaceContract; readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const open = (id: string): boolean => capabilityOf(contract, id)?.state === 'available';
  const can = { assets: open('workspace.assets'), integrations: open('management.integrations'), code: open('security.code'), findings: open('workspace.findings'), activity: open('workspace.activity') };
  const [again, setAgain] = useState(0);
  const overview = useRead<Overview>(send, can.assets || can.integrations ? OVERVIEW_PATH : null, readOverview, `The connected assets ${READ_FAILED}.`, again);
  const standing = useRead<Standing>(send, can.findings ? findingsPath() : null, readStanding, `The findings ${READ_FAILED}.`, again);
  const activity = useRead<Activity>(send, can.activity ? ACTIVITY_PATH : null, readActivity, `The activity ${READ_FAILED}.`, again);
  const selected = useMemo(() => (overview?.kind === 'ready' ? selectedRepositories(overview.value).slice(0, OVERVIEW_REPOSITORIES) : null), [overview]);
  const ids = useMemo(() => (can.code && selected ? selected.map(one => one.assetId) : null), [can.code, selected]);
  const latest = useLatest(send, ids);
  const ready = <T,>(value: Loaded<T> | null): T | null => (value?.kind === 'ready' ? value.value : null);
  const rows = useMemo(() => (selected && (!can.code || latest.done) ? repositoryRows(selected, ready(standing), latestFrom(latest.lists, latest.details)) : null),
    [selected, can.code, latest, standing]);
  const steps = nextSteps({ open: can, overview: ready(overview), rows, standing: ready(standing) });
  const failed = [overview, standing, activity].find((one): one is Extract<Loaded<unknown>, { kind: 'failed' }> => one?.kind === 'failed');
  const scans = recentScans([...latest.lists.values()]);
  const value = ready(standing);
  const sv = ready(overview);

  return (
    <div className="ws-overview">
      {failed ? <Failed said={failed.said} retry={() => setAgain(n => n + 1)} /> : null}
      <section className="ws-card ws-posture" aria-labelledby="wsOverviewPostureTitle">
        <div className="ws-card-head">
          <h2 className="ws-card-title" id="wsOverviewPostureTitle">Security posture</h2>
            {can.findings ? link('/workspace/findings', 'Open Findings') : null}
          </div>
          {!can.findings ? <p className="ws-text ws-muted">Findings are not available in this workspace, so there is no posture to show. Nothing has been checked here, which is not a clean result.</p> : null}
          {can.findings && standing?.kind === 'loading' ? <Reading what="Reading the workspace's findings…" /> : null}
          {value ? <Posture standing={value} /> : null}
          {/* With nothing selected there is nothing to count coverage of: no row of noughts. */}
          {sv && rows && rows.length ? <CoverageBand counts={coverageCounts(sv, rows)} /> : null}
      </section>
      <div className="ws-overview-mid" data-single={rows && rows.length ? undefined : 'true'}>
        <Steps steps={steps} link={link} />
        {rows && rows.length ? <RepositoryTable rows={rows} link={link} /> : null}
      </div>
      <div className="ws-overview-pair">
        {can.code && latest.done ? <RecentScans scans={scans} link={link} /> : null}
        {activity?.kind === 'ready' ? <RecentActivity activity={activity.value} link={link} /> : null}
      </div>
    </div>
  );
}
