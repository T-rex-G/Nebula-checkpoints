/*
 * The workspace's Code Security page, drawn inside the workspace shell once
 * the contract says security.code is available. What a scan's states,
 * findings and coverage mean is scan-model.ts's; this draws them.
 *
 * Only repositories selected in Assets can be scanned. A scan reads one
 * commit, and the commit is shown with it. A scan still queued or running is
 * asked about again every two seconds while the page is visible, one request
 * at a time, and not at all while the page is hidden or the scan is done.
 * Its outcome is said once in the page's live region.
 */
import { useEffect, useRef, useState } from 'react';
import type { ReactElement } from 'react';

import { ASSETS_PAGE, NO_ANSWER, failureText, selectedRepositories } from '../assets/assets-model.ts';
import {
  Callout, Failed, LeavesFocus, Meter, Outcome, Reading, Stat, StatusChip, StatusMark, ToneIcon, When, afterAgain, formatInstant, loaded, succeeded, useOverview, useSend, useVisible
} from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { useLiveActivity } from '../activity/use-live-activity.ts';
import { SeverityMark } from './FindingsPage.tsx';
import { dependenciesOf } from './dependencies-model.ts';
import { countText } from './known-model.ts';
import {
  SCANS_PATH, cancelPath, categoryLabel, classLabel, coverageLook, coverageStatement, elapsedText, ineligibleLine, groupFindings, isActive, locationOf, meterOf, nextPoll,
  lapseOf, readScanDetail, readScans, readStarted, requestKey, brokerLines, resultSummary, scanLook, scanPath, scanReasonText, scanSteps, scansPath, settles, shortCommit, shortDigest,
  stateLabel, scanSentence, verdictLabel, aheadText, attemptText, queueText, queuedFor, ranFor, recoveryText, retryText, stageText, stoppedText
} from './scan-model.ts';
import type { Finding, HeldRequest, Scan, ScanDetail, ScanState } from './scan-model.ts';
import { limitShort } from './scan-model.ts';
import { filtersSearch } from './findings-address.ts';
import { NO_FILTERS, assetCoverageWord, assetStatusLook, findingsPath, headPath, headText, newOpenOf, readChecked, readStanding, staleLine } from './standing-model.ts';
import type { AssetAssessment } from './standing-model.ts';
import { RepoName } from './AssetCoverage.tsx';
import { RepositoryWatch } from './RepositoryWatch.tsx';
import { useAskAgain } from './use-ask-again.ts';
import { WATCHES_PATH, nextWatchPoll, readWatches, triggerText } from './watch-model.ts';
import { repositoryInNeural } from '../neural/neural-address.ts';
import { repositoryRows } from '../overview/workspace-overview.ts';
import type { RepositoryRow } from '../overview/workspace-overview.ts';

function Commit({ commit }: { readonly commit: string | null }): ReactElement {
  if (!commit) return <>Not fixed yet</>;
  return (
    <details className="ws-commit">
      <summary><span className="ws-mono ws-id">{shortCommit(commit)}</span><span className="ws-sr">, show the full commit</span></summary>
      <code className="ws-mono">{commit}</code>
    </details>
  );
}

/* `to` is where the finding is looked into and decided about; none where the scan shown is not the one that its repository's findings are counted from. */
function FindingItem({ finding, to, link }: { readonly finding: Finding; readonly to: string | null; readonly link: PageLinkOf }): ReactElement {
  return (
    <li className="ws-finding" data-severity={finding.severity}>
      <p className="ws-row-title">{to ? link(to, finding.title) : finding.title}</p>
      <p className="ws-row-meta">
        <span className="ws-mono">{locationOf(finding) ?? 'No file named'}</span>
        <span aria-hidden="true"> · </span>{categoryLabel(finding.category)}
        <span aria-hidden="true"> · </span>{verdictLabel(finding.verdict)}
        <span aria-hidden="true"> · </span>rule <span className="ws-mono">{finding.ruleId}</span>
      </p>
      {finding.why ? <p className="ws-text">{finding.why}</p> : null}
      {finding.fix ? <p className="ws-text ws-muted">Fix: {finding.fix}</p> : null}
    </li>
  );
}

/*
 * Where a scan stands, as three steps: done, the one it is at, what is still to come, and what it never reached. The
 * steps keep their places as the state moves, so a step's change of state eases in place.
 */
function ScanSteps({ scan }: { readonly scan: Scan }): ReactElement {
  const { state } = scan;
  const steps = scanSteps(scan);
  const look = scanLook(state);
  const ended = !isActive(state);
  return (
    <ol className="ws-steps" aria-label="Scan progress">
      {steps.map((one, at) => {
        const result = ended && at === steps.length - 1;
        /* Keyed by its place in the three, so the same step stays as its state changes. */
        return (
          <li key={at} className="ws-step" data-state={one.state} data-tone={result ? look.tone : undefined} aria-current={one.state === 'current' ? 'step' : undefined}>
            {result ? <ToneIcon glyph={look.glyph} /> : <span className="ws-step-dot" aria-hidden="true" />}
            <span className="ws-step-label">{one.label}{one.state === 'skipped' ? <span className="ws-sr">, not reached</span> : null}</span>
          </li>
        );
      })}
    </ol>
  );
}

/* A severity with more findings than this is laid open on request, below the graver ones. */
const MOST_LAID_OPEN = 20;
/*
 * What a scan found, the gravest first. Where it is the result that its repository's findings are counted from, each leads to its own page; `isEarlier`
 * where they are counted from another. Until the findings are read neither is known, and neither is said.
 */
function ScanFindings({ detail, countedOf, isEarlier, link }: {
  readonly detail: ScanDetail; readonly countedOf: string | null; readonly isEarlier: boolean; readonly link: PageLinkOf;
}): ReactElement | null {
  const groups = groupFindings(detail.findings);
  if (!groups.length) return null;
  const at = (finding: string | null): string => `/workspace/findings${filtersSearch({ ...NO_FILTERS, assetId: countedOf ?? NO_FILTERS.assetId }, finding)}`;
  return (
    <section className="ws-block" aria-labelledby="wsFindingsTitle">
      <div className="ws-block-head">
        <h2 className="ws-section-title" id="wsFindingsTitle">Findings</h2>
        {countedOf ? <div className="ws-actions">{link(at(null), 'Search and decide in Findings')}</div> : null}
      </div>
      {isEarlier ? <p className="ws-text ws-muted">This repository&apos;s findings are counted from another scan, so what was found here is told as it was then.</p> : null}
      {groups.map((group, nth) => (
        <details className="ws-group ws-ids" key={group.severity} open={nth === 0 || group.findings.length <= MOST_LAID_OPEN}>
          <summary><SeverityMark severity={group.severity}>{group.label}</SeverityMark> {group.findings.length}</summary>
          <ul className="ws-rows" aria-label={`${group.label} findings`}>
            {group.findings.map(finding => <FindingItem key={finding.findingId} finding={finding} link={link} to={countedOf ? at(`${countedOf}/${finding.findingId}`) : null} />)}
          </ul>
        </details>
      ))}
    </section>
  );
}

function ScanView({ detail, asset, visible, cancelling, cancelError, onCancel, link }: {
  readonly detail: ScanDetail; readonly visible: boolean; readonly cancelling: boolean; readonly cancelError: string | null; readonly onCancel: (scan: Scan) => void;
  /* Its repository as the findings have it; null until they are read. */
  readonly asset: AssetAssessment | null; readonly link: PageLinkOf;
}): ReactElement {
  const counted = asset?.latestSucceeded?.scanId ?? null;
  const { scan, coverage, broker } = detail;
  const summary = resultSummary(detail);
  const why = scanReasonText(scan.reason);
  const statement = coverage ? coverageStatement(coverage) : null;
  const took = elapsedText(scan.requestedAt, scan.finishedAt);
  const attempt = attemptText(scan);
  const where = stageText(scan);
  const retry = retryText(scan);
  const stopped = stoppedText(scan);
  const recovery = recoveryText(scan);
  const waited = queuedFor(scan);
  const ran = ranFor(scan);
  const ahead = aheadText(scan);
  const held = queueText(scan);
  return (
    <>
      <section className="ws-block" aria-labelledby="wsScanTitle">
        <div className="ws-block-head">
          <h2 className="ws-section-title" id="wsScanTitle" tabIndex={-1}>Scan of {scan.fullName}</h2>
          {/*
            * Keyed by the scan alone, so queued becoming running does not start the few pulses over; live only while the
            * page is in view, as its questions are, so a hidden page's chip does not pulse for a scan no one is asking about.
            */}
          <StatusChip key={scan.scanId} look={scanLook(scan.state)} live={isActive(scan.state) && visible}>{stateLabel(scan.state)}</StatusChip>
        </div>
        {/* A scan that finished with a result went through all three, and says so in one word. */}
        {scan.state === 'succeeded' ? null : <ScanSteps scan={scan} />}
        {where ? <p className="ws-text">{where}</p> : null}
        {held ? <Callout tone="info"><p className="ws-text">{held}</p></Callout> : null}
        {summary ? <p className="ws-summary">{summary}</p> : null}
        <dl className="ws-stats">
          <Stat label="Commit"><Commit commit={scan.commit} /></Stat>
          <Stat label={triggerText(scan.trigger) ? 'Queued on its own' : 'Requested'} detail={triggerText(scan.trigger)}><When at={scan.requestedAt} /></Stat>
          {attempt ? <Stat label="Attempt">{attempt}</Stat> : null}
          {ahead ? <Stat label="In the queue">{ahead}</Stat> : null}
          {ran ? <Stat label={scan.finishedAt || scan.lapsedAt ? 'Ran for' : 'Running for'}>{ran}</Stat> : null}
          {isActive(scan.state) && scan.lastProgressAt ? <Stat label="Last progress"><When at={scan.lastProgressAt} /></Stat> : null}
          {lapseOf(scan) === 'waiting' && scan.retryAt ? <Stat label="Next try"><When at={scan.retryAt} /></Stat> : null}
        </dl>
        {scan.startedAt || broker ? (
          <details className="ws-ids">
            <summary>Its times and its rules</summary>
            <dl className="ws-stats">
              {waited ? <Stat label="Queued for">{waited}</Stat> : null}
              {scan.startedAt ? <Stat label="Started"><When at={scan.startedAt} /></Stat> : null}
              {scan.finishedAt ? <Stat label="Finished"><When at={scan.finishedAt} /></Stat> : null}
              {/* From the request: the time in the queue is in it. */}
              {took ? <Stat label="Request to finish">{took}</Stat> : null}
              {broker ? (
                <Stat label="Ruleset">
                  <details className="ws-commit">
                    <summary><span className="ws-mono ws-id">{shortDigest(broker.rulesetDigest)}</span><span className="ws-sr">, show the full ruleset digest</span></summary>
                    <code className="ws-mono">{broker.rulesetDigest}</code>
                  </details>
                </Stat>
              ) : null}
            </dl>
          </details>
        ) : null}
        {scan.state !== 'succeeded' || why ? (
          <p className="ws-text ws-muted">{scanSentence(scan, formatInstant)}{why ? ` ${why}` : ''}{stopped ? ` ${stopped}` : ''}</p>
        ) : null}
        {retry ? <p className="ws-text ws-muted">{retry}</p> : null}
        {recovery ? <p className="ws-text">{recovery}</p> : null}
        {isActive(scan.state) ? (
          <>
            <p className="ws-text ws-muted">This page asks about the scan again every two seconds while it is open.</p>
            <div className="ws-actions">
              <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" disabled={cancelling} aria-label={`Cancel scan of ${scan.fullName}`}
                onClick={() => onCancel(scan)}>{cancelling ? 'Cancelling…' : 'Cancel scan'}</button>
            </div>
          </>
        ) : null}
        {cancelError ? <Callout tone="critical" alert>{cancelError}</Callout> : null}
      </section>
      <ScanFindings detail={detail} countedOf={asset && counted === scan.scanId ? asset.assetId : null} isEarlier={counted !== null && counted !== scan.scanId} link={link} />
      {statement ? (
        <section className="ws-block" aria-labelledby="wsCoverageTitle">
          <div className="ws-block-head">
            <h2 className="ws-section-title" id="wsCoverageTitle">Coverage</h2>
            <StatusChip look={coverageLook(statement.complete)}>{statement.complete ? 'Complete' : 'Incomplete'}</StatusChip>
          </div>
          <p className="ws-text">{statement.headline}</p>
          {coverage ? (
            <dl className="ws-stats">
              <Stat label="Eligible files read">{coverage.read} of {coverage.eligible}<Meter ratio={meterOf(coverage.read, coverage.eligible)} /></Stat>
              <Stat label="Files in the tree">{coverage.filesInTree}</Stat>
              <Stat label="Could not be read">{coverage.unreadable}</Stat>
            </dl>
          ) : null}
          <h3 className="ws-subtitle">As the scanner reports</h3>
          <ul className="ws-list">
            {statement.details.map(line => <li key={line}>{line}</li>)}
          </ul>
          {coverage && coverage.classes ? (
            <details className="ws-ids">
              <summary>By class of file, as the scanner counts</summary>
              <p className="ws-text ws-muted">The scanner's own split. The service holds its totals to the broker's record, not each class.</p>
              <table className="ws-table ws-table-narrow">
                <caption className="ws-sr">Files of each class in the tree and how many the scanner says it was given, as the scanner counts them</caption>
                <thead><tr><th scope="col">Class</th><th scope="col" className="ws-num">In the tree</th><th scope="col" className="ws-num">Released</th></tr></thead>
                <tbody>
                  {coverage.classes.map(one => (
                    <tr key={one.name}>
                      <th scope="row">{classLabel(one.name)}</th><td className="ws-num">{one.inTree}</td>
                      <td className="ws-num">{one.released}<Meter ratio={meterOf(one.released, one.inTree)} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {coverage.ineligible && ineligibleLine(coverage.ineligible) ? <p className="ws-text ws-muted">{ineligibleLine(coverage.ineligible)}</p> : null}
            </details>
          ) : null}
          {broker ? (
            <details className="ws-ids">
              <summary>As the broker recorded</summary>
              <ul className="ws-list">{brokerLines(broker).map(line => <li key={line}>{line}</li>)}</ul>
            </details>
          ) : null}
        </section>
      ) : null}
    </>
  );
}

/*
 * Each selected repository at a glance: where its latest scan left it, the result its findings are counted from with
 * how much was read and the limits it recorded, and the engine and ruleset that result was published under. Choosing
 * one shows its scans below.
 */
const REPOSITORIES_ID = 'wsCodeReposTitle';
function RepositorySummary({ rows, newOpen, chosen, onChoose, link }: {
  readonly rows: readonly RepositoryRow[]; readonly chosen: string | null; readonly onChoose: (assetId: string) => void; readonly link: PageLinkOf;
  /* How many open findings of a repository its result before did not have; null where none was compared. */
  readonly newOpen: (assetId: string) => number | null;
}): ReactElement {
  /* What the result changed, and nothing where it could not be told. */
  const newOf = ({ assetId, fullName }: RepositoryRow): ReactElement | null => {
    const fresh = newOpen(assetId);
    if (fresh === null) return null;
    if (!fresh) return <span className="ws-row-meta">Nothing new and open since the result before</span>;
    const text = `${fresh} new since the result before`;
    return <span className="ws-row-meta">{link(`/workspace/findings${filtersSearch({ ...NO_FILTERS, assetId, trend: 'new' }, null)}`, text, `${text}: ${fullName}`)}</span>;
  };
  /* What is known of its packages now, which may have changed since the result was made (ADR-125). */
  const knownOf = (row: RepositoryRow): ReactElement | null => {
    const text = row.known ? countText(row.known) : null;
    return text ? <span className="ws-row-meta">{text} {link(dependenciesOf(row.assetId), 'See its packages', `See the packages of ${row.fullName}`)}</span> : null;
  };
  const engineOf = (row: RepositoryRow): ReactElement | string => {
    const scan = row.result ?? row.latest;
    if (!scan) return 'Not scanned';
    return (
      <span className="ws-cell-stack">
        <span>{scan.engine === 'uranus' ? 'Uranus' : scan.engine} {scan.engineVersion}</span>
        {scan.rulesetDigest ? <span className="ws-row-meta">ruleset <span className="ws-mono ws-id" title={scan.rulesetDigest}>{shortDigest(scan.rulesetDigest)}</span></span> : null}
      </span>
    );
  };
  const resultOf = (row: RepositoryRow): ReactElement => {
    if (!row.result) return <span className="ws-muted">No result yet</span>;
    const { coverage } = row.result;
    return (
      <span className="ws-cell-stack">
        <span>{coverage.read.toLocaleString()} of {coverage.eligible.toLocaleString()} eligible files<Meter ratio={meterOf(coverage.read, coverage.eligible)} /></span>
        {coverage.limits.length ? <span className="ws-row-meta">Limits: {coverage.limits.map(limitShort).join(', ')}</span> : null}
        {newOf(row)}
        {knownOf(row)}
      </span>
    );
  };
  const latestOf = (row: RepositoryRow): ReactElement => (
    <span className="ws-cell-stack">
      <StatusMark look={assetStatusLook(row.status)}>{assetCoverageWord(row.status)}</StatusMark>
      {row.latest ? <span className="ws-row-meta"><When at={row.latest.requestedAt} />{row.latest.attempts > 1 ? ` · attempt ${row.latest.attempts} of ${row.latest.maxAttempts}` : ''}</span> : null}
      {row.stale.length ? <span className="ws-row-meta ws-stale">{staleLine(row.stale, 'Result from an earlier scan')}</span> : null}
    </span>
  );
  /* The name starts with the words shown, so a person who speaks to the page can say what they see. */
  const showWord = (shown: boolean): string => (shown ? 'Shown below' : 'Show scans');
  const show = (row: RepositoryRow): ReactElement => (
    <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-pressed={row.assetId === chosen} onClick={() => onChoose(row.assetId)}
      aria-label={`${showWord(row.assetId === chosen)}: ${row.fullName}`}>{showWord(row.assetId === chosen)}</button>
  );
  return (
    <section className="ws-block" aria-labelledby={REPOSITORIES_ID}>
      <div className="ws-block-head">
        <h2 className="ws-section-title" id={REPOSITORIES_ID} tabIndex={-1}>Repositories</h2>
        <p className="ws-row-meta">Each one's latest scan, and the result its findings are counted from</p>
      </div>
      <table className="ws-table ws-only-wide">
        <caption className="ws-sr">Each selected repository's latest scan, its counted result and the engine that produced it</caption>
        <thead><tr><th scope="col">Repository</th><th scope="col">Latest scan</th><th scope="col">Counted result</th><th scope="col">Engine</th><th scope="col"><span className="ws-sr">Scans</span></th></tr></thead>
        <tbody>
          {rows.map(row => (
            <tr key={row.assetId} aria-current={row.assetId === chosen ? 'true' : undefined}>
              <th scope="row"><RepoName name={row.fullName} /></th>
              <td>{latestOf(row)}</td><td>{resultOf(row)}</td><td>{engineOf(row)}</td><td className="ws-cell-end">{show(row)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <ul className="ws-cards ws-only-narrow" aria-label="Selected repositories">
        {rows.map(row => (
          <li key={row.assetId} className="ws-mini" aria-current={row.assetId === chosen ? 'true' : undefined}>
            <p className="ws-row-title"><RepoName name={row.fullName} /></p>
            {latestOf(row)}
            <p className="ws-row-meta">{resultOf(row)}</p>
            <p className="ws-row-meta">{engineOf(row)}</p>
            <div>{show(row)}</div>
          </li>
        ))}
      </ul>
    </section>
  );
}

/*
 * Where the default branch was when GitHub was last asked, against the result shown, and the button that asks again.
 * It asks only when pressed; the service asks on its own only where an owner turned that on (RepositoryWatch.tsx), and
 * the words say when it was checked either way.
 */
function BranchHead({ asset, send, onChecked }: { readonly asset: AssetAssessment; readonly send: Send; readonly onChecked: (said: string) => void }): ReactElement {
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const check = async (): Promise<void> => {
    setChecking(true);
    setError(null);
    const answer = await send('POST', headPath(asset.assetId));
    setChecking(false);
    const head = answer && succeeded(answer) ? readChecked(answer.body) : null;
    if (head) { onChecked(`${asset.fullName}: ${headText({ ...asset, head }, formatInstant)}`); return; }
    if (!answer) { setError(NO_ANSWER); return; }
    setError(succeeded(answer) ? 'The service did not say which commit the branch is at.' : failureText(answer));
  };
  return (
    <div className="ws-head-check">
      <p className="ws-text ws-muted">{headText(asset, formatInstant)}</p>
      <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" disabled={checking || !asset.authorityCurrent} onClick={() => { void check(); }}>
        {checking ? 'Checking…' : 'Check for newer commits'}
      </button>
      {error ? <Callout tone="critical" alert>{error}</Callout> : null}
    </div>
  );
}

/*
 * A value read from one path, asked again when `again` moves; what was shown stays while the same thing is asked again.
 * With `keep` it also stays when that fails, and `failed` says why: for what the page asks for by itself, time after time.
 * `put` shows a value the service has just answered with elsewhere.
 */
function useLoaded<T>(send: Send, path: string | null, again: number, read: (body: unknown) => T | null, unreadable: string, keep = false) {
  const [standing, setStanding] = useState<{ readonly path: string | null; readonly loaded: Loaded<T>; readonly failed: string | null }>({ path: null, loaded: { kind: 'loading' }, failed: null });
  const [asking, setAsking] = useState(false);
  useEffect(() => {
    if (!path) return undefined;
    let live = true;
    setAsking(true);
    void (async () => {
      const answer = await send('GET', path);
      if (!live) return;
      const next = loaded(answer, read, unreadable);
      setStanding(now => {
        const after = keep && now.path === path ? afterAgain(now.loaded, next, answer) : next;
        return next.kind === 'failed' && after === now.loaded ? { ...now, failed: next.said } : { path, loaded: after, failed: null };
      });
      setAsking(false);
    })();
    return () => { live = false; };
  }, [send, path, again, read, unreadable, keep]);
  const put = (value: T): void => setStanding({ path, loaded: { kind: 'ready', value }, failed: null });
  /* An answer for another path than the one asked about now is not shown under it. */
  return { ...(standing.path === path ? standing : { loaded: { kind: 'loading' } as const, failed: null }), asking, put };
}

const SCANS_ID = 'wsScansTitle';
/* A repository's or scan's id as the plane mints it: "5a1b2c3d-0000-4000-8000-000000000001" matches; "../x" and "ABC" do not.
   https://regex101.com/?flavor=javascript&regex=%5E%5B0-9a-f%5D%7B8%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B4%7D-%5B0-9a-f%5D%7B12%7D%24&testString=5a1b2c3d-0000-4000-8000-000000000001%0A..%2Fx */
const MINTED = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/* The repository and the scan the address names (Scan history links here with both); anything else is not one. */
const named = (name: 'asset' | 'scan'): string | null => {
  const value = new URLSearchParams(window.location.search).get(name);
  return value && MINTED.test(value) ? value : null;
};

/* What the page read again by itself and could not: what is shown stays, said to be from before, with a way to ask once more. It goes once that is answered, and focus in it to the heading it speaks for. */
function NotReadAgain({ said, of, retry }: { readonly said: string | null; readonly of: string; readonly retry: () => void }): ReactElement | null {
  if (!said) return null;
  return (
    <LeavesFocus to={() => document.getElementById(of)?.focus()}>
      <Callout tone="serious" alert>
        <p className="ws-text">{said} What is shown is from the earlier read. <button type="button" className="ws-link-button" onClick={retry}>Read it again</button></p>
      </Callout>
    </LeavesFocus>
  );
}

export function CodeSecurityPage({ deps, link, workspaceId }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly workspaceId: string }): ReactElement {
  const send = useSend(deps);
  const { standing: overview, reload: reloadOverview } = useOverview(send, true);
  const [said, say] = useState('');
  const [chosen, choose] = useState<string | null>(() => named('asset'));
  const [open, setOpen] = useState<string | null>(() => named('scan'));
  /* The repository and the scan open are kept in the address, so a reload or a link opens them again. */
  useEffect(() => {
    const params = new URLSearchParams();
    if (chosen) params.set('asset', chosen);
    if (chosen && open) params.set('scan', open);
    const search = params.toString() ? `?${params.toString()}` : '';
    if (search !== window.location.search) window.history.replaceState(window.history.state, '', `${window.location.pathname}${search}`);
  }, [chosen, open]);
  const [scansAgain, setScansAgain] = useState(0);
  const [detailAgain, setDetailAgain] = useState(0);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);
  const visible = useVisible();
  const was = useRef<{ readonly id: string; readonly state: ScanState } | null>(null);
  const held = useRef<HeldRequest | null>(null);

  const repositories = overview.kind === 'ready' ? selectedRepositories(overview.value) : [];
  const ids = repositories.map(one => one.assetId).join(' ');
  const scans = useLoaded(send, chosen ? scansPath(chosen) : null, scansAgain, readScans, 'The list of scans could not be read.', true);
  const detail = useLoaded(send, open ? scanPath(open) : null, detailAgain, readScanDetail, 'This scan could not be read, so nothing of it is shown.');
  /* The per-asset assessment, for the summary of every repository; read again when a scan ends. The rest of the page works without it. */
  const [assessedAgain, setAssessedAgain] = useState(0);
  const assessment = useLoaded(send, findingsPath(), scansAgain + assessedAgain, readStanding, 'The summary of every repository could not be read.', true);
  const summaryRows = assessment.loaded.kind === 'ready' ? repositoryRows(assessment.loaded.value, new Date()) : null;
  useAskAgain(!assessment.asking && Boolean(summaryRows?.some(row => row.known && !row.known.current)), scansAgain, () => setAssessedAgain(n => n + 1));
  const chosenAsset = assessment.loaded.kind === 'ready' ? assessment.loaded.value.assets.find(one => one.assetId === chosen) ?? null : null;
  const shown = detail.loaded.kind === 'ready' ? detail.loaded.value : null;

  /* The repository chosen stays chosen while it is selected; otherwise the first selected one is. */
  useEffect(() => {
    if (overview.kind !== 'ready') return;
    const listed = ids ? ids.split(' ') : [];
    if (!chosen || !listed.includes(chosen)) choose(listed[0] ?? null);
  }, [ids, chosen, overview.kind]);

  /* The scan open stays open while it is listed; otherwise the newest is. */
  useEffect(() => {
    if (scans.loaded.kind !== 'ready') return;
    const listed = scans.loaded.value;
    setOpen(now => (now && listed.some(one => one.scanId === now) ? now : listed[0]?.scanId ?? null));
  }, [scans.loaded]);

  /* A scan still going is asked about again, once the last answer is in, while the page is visible. */
  const state = shown?.scan.state ?? null;
  useEffect(() => {
    const wait = state ? nextPoll({ state, visible, asking: detail.asking }) : null;
    if (wait === null) return undefined;
    const timer = window.setTimeout(() => setDetailAgain(n => n + 1), wait);
    return () => window.clearTimeout(timer);
  }, [state, visible, detail.asking]);

  /* A scan opened from what brought it, further up the page: its heading takes focus once it is drawn. */
  const wanted = useRef<string | null>(null);
  useEffect(() => {
    if (!shown || wanted.current !== shown.scan.scanId) return;
    wanted.current = null;
    document.getElementById('wsScanTitle')?.focus();
  }, [shown]);

  /* A scan that has just ended: said once, and the list read again. */
  useEffect(() => {
    if (!shown) return;
    const before = was.current;
    was.current = { id: shown.scan.scanId, state: shown.scan.state };
    if (!before || before.id !== shown.scan.scanId || !isActive(before.state) || isActive(shown.scan.state)) return;
    say(`Scan of ${shown.scan.fullName}: ${stateLabel(shown.scan.state).toLowerCase()}. ${resultSummary(shown) ?? scanSentence(shown.scan, formatInstant)}`);
    setScansAgain(n => n + 1);
  }, [shown]);

  const chosenName = repositories.find(one => one.assetId === chosen)?.fullName ?? '';

  /* What is scanned on its own: read with the page, again as each scan ends, and every quarter of a minute while the repository shown is one of them. */
  const [watchesAgain, setWatchesAgain] = useState(0);
  const watches = useLoaded(send, repositories.length ? WATCHES_PATH : null, scansAgain + watchesAgain, readWatches, 'Whether this repository is scanned on its own could not be read.', true);
  const watchesRead = watches.loaded.kind === 'ready' ? watches.loaded.value : null;
  const watch = watchesRead?.watches.find(one => one.assetId === chosen) ?? null;
  const watchPoll = nextWatchPoll({ watch, failed: watches.failed !== null, visible, asking: watches.asking });
  useEffect(() => {
    if (watchPoll === null) return undefined;
    const timer = window.setTimeout(() => setWatchesAgain(n => n + 1), watchPoll);
    return () => window.clearTimeout(timer);
  }, [watchPoll]);

  /*
   * And at once when the service records something of a repository: a scan asked for, begun or ended by anyone, or its
   * approval changed. The stream says that something happened; what is shown is what is read then. What nothing is
   * recorded of, such as a look that found nothing new, is what the reads above are for.
   */
  const readAgain = (): void => setScansAgain(n => n + 1);
  /* Which repositories are selected is read again too, except for what is recorded of a scan, which selects none. */
  const readAll = (): void => { readAgain(); reloadOverview(); };
  useLiveActivity(repositories.length ? workspaceId : null, null, {
    onOpen: readAll, onStale: readAll,
    onEvents: events => {
      if (events.some(event => event.scanId === null)) readAll();
      else readAgain();
    }
  });

  /* The service has looked, or a scan began or ended, with nobody here asking: the list is read again. A whole scan can pass between two reads, so one in progress is not the only sign. */
  const stirred = useRef<{ readonly assetId: string | null; readonly mark: string } | null>(null);
  const mark = watchesRead ? `${watch?.liveScanId ?? ''} ${watch?.lastLookAt ?? ''}` : null;
  useEffect(() => {
    if (mark === null) return;
    const before = stirred.current;
    stirred.current = { assetId: chosen, mark };
    if (before && before.assetId === chosen && before.mark !== mark) setScansAgain(n => n + 1);
  }, [chosen, mark]);
  /* Each scan the service made on its own since the list was last read is said, wherever it now stands; and said again once it has ended, unless it is the one open, whose end is said above. */
  const known = useRef<{ readonly assetId: string | null; readonly states: ReadonlyMap<string, ScanState> } | null>(null);
  const listed = scans.loaded.kind === 'ready' ? scans.loaded.value : null;
  useEffect(() => {
    if (!listed) return;
    const before = known.current;
    known.current = { assetId: chosen, states: new Map(listed.map(one => [one.scanId, one.state])) };
    if (!before || before.assetId !== chosen) return;
    const news = listed.filter(one => {
      const then = before.states.get(one.scanId);
      return triggerText(one.trigger) && (then === undefined || (isActive(then) && !isActive(one.state) && one.scanId !== was.current?.id));
    });
    /* The earliest first, each with its commit: a notice of the same words as the one before is not said again. */
    const said = news.reverse().map(one => `An automatic scan of ${one.fullName}${one.commit ? ` at ${shortCommit(one.commit)}` : ''}, ${triggerText(one.trigger)}: ${stateLabel(one.state).toLowerCase()}.`);
    if (said.length) say(said.join(' '));
  }, [chosen, listed]);

  const start = async (): Promise<void> => {
    if (!chosen) return;
    setStarting(true);
    setStartError(null);
    /* Asked again after no answer, or the service's own failure: the same key, so the same scan. */
    const request = requestKey(held.current, chosen, () => crypto.randomUUID());
    held.current = request;
    const answer = await send('POST', SCANS_PATH, { assetId: chosen, idempotencyKey: request.key });
    if (settles(answer ? answer.status : null)) held.current = null;
    setStarting(false);
    const started = answer && succeeded(answer) ? readStarted(answer.body) : null;
    if (started) {
      setOpen(started.scanId);
      setScansAgain(n => n + 1);
      say(`A scan of ${chosenName} was requested: ${stateLabel(started.state).toLowerCase()}.`);
      return;
    }
    if (!answer) { setStartError(NO_ANSWER); return; }
    setScansAgain(n => n + 1);
    setStartError(succeeded(answer) ? 'The service did not say which scan it started. The list below is as it now stands.' : failureText(answer));
  };

  const cancel = async (scan: Scan): Promise<void> => {
    setCancelling(true);
    setCancelError(null);
    const answer = await send('POST', cancelPath(scan.scanId));
    setCancelling(false);
    setDetailAgain(n => n + 1);
    if (answer && succeeded(answer)) { say(`Cancelling the scan of ${scan.fullName} was asked for.`); return; }
    setCancelError(answer ? failureText(answer) : NO_ANSWER);
  };

  if (overview.kind === 'loading') return <Reading what="Reading this workspace's selected repositories…" />;
  if (overview.kind === 'failed') return <Failed said={overview.said} retry={reloadOverview} takesFocus={overview.isGone} />;
  if (repositories.length === 0) {
    return (
      <section className="ws-block" aria-labelledby="wsCodeEmpty">
        <h2 className="ws-section-title" id="wsCodeEmpty">No repository selected</h2>
        <p className="ws-text ws-muted">Code Security reads only repositories selected in Assets, and none is selected in this workspace. Nothing has been scanned.</p>
        {link(ASSETS_PAGE, 'Select repositories in Assets')}
      </section>
    );
  }
  const history = link(chosen ? `/workspace/security/code/scans?repo=${chosen}` : '/workspace/security/code/scans', 'Scan history');
  return (
    <>
      <Outcome said={said} />
      {assessment.loaded.kind === 'loading' ? <Reading what="Reading the summary of every repository…" /> : null}
      {assessment.loaded.kind === 'failed' ? <Failed said={assessment.loaded.said} retry={readAgain} takesFocus={assessment.loaded.isGone} /> : null}
      <NotReadAgain said={assessment.failed} of={REPOSITORIES_ID} retry={readAgain} />
      {summaryRows && summaryRows.length ? (
        <RepositorySummary rows={summaryRows} chosen={chosen} link={link} newOpen={assetId => (assessment.loaded.kind === 'ready' ? newOpenOf(assessment.loaded.value, assetId) : null)} onChoose={assetId => { choose(assetId); setOpen(null); setStartError(null); setCancelError(null); }} />
      ) : null}
      <section className="ws-block" aria-labelledby="wsScanStartTitle">
        <h2 className="ws-sr" id="wsScanStartTitle">Start a scan</h2>
        <div className="ws-toolbar">
          <div className="ws-field">
            <label className="ws-fact-label" htmlFor="wsScanRepository">Selected repository</label>
            <select id="wsScanRepository" className="ws-select" value={chosen ?? ''}
              onChange={event => { choose(event.target.value); setOpen(null); setStartError(null); setCancelError(null); }}>
              {repositories.map(one => <option key={one.assetId} value={one.assetId}>{one.fullName}</option>)}
            </select>
          </div>
          <button type="button" className="ws-btn ws-btn-primary" disabled={starting || !chosen} onClick={() => { void start(); }}>
            {starting ? 'Requesting…' : 'Start a scan'}
          </button>
        </div>
        <p className="ws-text ws-muted">A scan reads the repository at one commit, through the service, and changes nothing in it.</p>
        {chosenAsset ? <BranchHead key={chosenAsset.assetId} asset={chosenAsset} send={send} onChecked={text => { say(text); setScansAgain(n => n + 1); }} /> : null}
        {startError ? <Callout tone="critical" alert>{startError}</Callout> : null}
      </section>
      {watches.loaded.kind === 'failed' ? <Failed said={watches.loaded.said} retry={() => setWatchesAgain(n => n + 1)} takesFocus={watches.loaded.isGone} /> : null}
      {watches.failed ? <Callout tone="serious" alert><p className="ws-text">{watches.failed} What is shown of automatic scans is what the service last said. It is asked again every fifteen seconds.</p></Callout> : null}
      {watchesRead && chosen ? (
        <RepositoryWatch key={chosen} assetId={chosen} fullName={chosenName} standing={watchesRead} send={send}
          onOpen={scanId => { wanted.current = scanId; setOpen(scanId); setDetailAgain(n => n + 1); }}
          onChanged={(text, now) => { say(text); if (now) watches.put(now); setWatchesAgain(n => n + 1); }} onRefused={() => setWatchesAgain(n => n + 1)} />
      ) : null}
      <section className="ws-block" aria-labelledby={SCANS_ID}>
        <div className="ws-block-head">
          <h2 className="ws-section-title" id={SCANS_ID} tabIndex={-1}>Scans of {chosenName}</h2>
          <div className="ws-actions">{history}{chosen ? link(repositoryInNeural(chosen), 'See how it relates', `See how it relates: ${chosenName}`) : null}</div>
        </div>
        {scans.loaded.kind === 'loading' ? <Reading what="Reading this repository's scans…" /> : null}
        {scans.loaded.kind === 'failed' ? <Failed said={scans.loaded.said} retry={readAgain} takesFocus={scans.loaded.isGone} /> : null}
        <NotReadAgain said={scans.failed} of={SCANS_ID} retry={readAgain} />
        {scans.loaded.kind === 'ready' && scans.loaded.value.length === 0 ? <p className="ws-text ws-muted">This repository has not been scanned.</p> : null}
        {scans.loaded.kind === 'ready' && scans.loaded.value.length > 0 ? (
          <ul className="ws-rows">
            {scans.loaded.value.map(scan => (
              <li key={scan.scanId}>
                <button type="button" className="ws-row-button ws-scan-row" aria-current={scan.scanId === open ? 'true' : undefined} onClick={() => setOpen(scan.scanId)}>
                  <span className="ws-row-title"><StatusMark look={scanLook(scan.state)}>{stateLabel(scan.state)}</StatusMark></span>
                  <span className="ws-row-meta">{triggerText(scan.trigger) ? 'Queued' : 'Requested'} <When at={scan.requestedAt} />{triggerText(scan.trigger) ? `, ${triggerText(scan.trigger)}` : ''}</span>
                  <span className="ws-row-meta">{scan.commit ? <span className="ws-mono">{shortCommit(scan.commit)}</span> : 'No commit yet'}</span>
                  <span className="ws-row-meta">{scan.findingCount === null ? '—' : `${scan.findingCount} ${scan.findingCount === 1 ? 'finding' : 'findings'}`}</span>
                </button>
              </li>
            ))}
          </ul>
        ) : null}
      </section>
      {open && detail.loaded.kind === 'loading' ? <Reading what="Reading this scan…" /> : null}
      {open && detail.loaded.kind === 'failed' ? <Failed said={detail.loaded.said} retry={() => setDetailAgain(n => n + 1)} /> : null}
      {shown ? (
        <ScanView detail={shown} asset={chosenAsset} visible={visible} cancelling={cancelling} cancelError={cancelError} link={link} onCancel={one => { void cancel(one); }} />
      ) : null}
    </>
  );
}
