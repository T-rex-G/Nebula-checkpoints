/*
 * The parts of a workspace's first page (NX-8, ADR-128), each drawn from the one answer posture-model.ts reads: what is
 * open and how much of the code was read, what to look at first, what changed, and what is known of the packages in
 * use, of earlier results and of the branches that are followed.
 *
 * How grave, how sure, what was decided and how old are four things and look like four: a severity is a shape and a
 * tone, what is not confirmed is striped in it, a decision is counted in ink, and what is not current is said in words.
 * Every figure that counts records leads to those records, with the repository the page is of.
 */
import { useId, useLayoutEffect, useRef } from 'react';
import type { ReactElement, ReactNode, RefObject } from 'react';

import { Callout, Stat, StatusMark, ToneIcon, When, formatInstant } from '../assets/AssetPages.tsx';
import type { Held, PageLinkOf } from '../assets/AssetPages.tsx';
import type { Look } from '../assets/assets-model.ts';
import { CoverageSplit, RepoName } from '../code-security/AssetCoverage.tsx';
import { SeverityMark } from '../code-security/FindingsPage.tsx';
import { UNASKED } from '../code-security/assurance-model.ts';
import { SEVERITIES, secondsText, severityLabel } from '../code-security/scan-model.ts';
import type { Severity } from '../code-security/scan-model.ts';
import { assetCoverageWord, assetStatusLook, staleLine } from '../code-security/standing-model.ts';
import { ChangeChart } from './ChangeChart.tsx';
import {
  METRICS, NO_VIEW, WINDOWS, activityLink, advisoryFigures, assuranceFigures, assuranceLink, changeFigures, changeSentence, coverageFigures, dayBars, dependenciesLink, feedSentence, findingsLink,
  followedFigures, followedSentence, lookFirst, openFigures, reviewLink, scanLink
} from './posture-model.ts';
import type { ChangeFigures, OpenFigures, Posture, PostureRow, View } from './posture-model.ts';

/* What every part is given: the answer, the view that it is of, its repositories, and how a link is made. */
interface Part { readonly posture: Posture; readonly view: View; readonly rows: readonly PostureRow[]; readonly link: PageLinkOf }

/*
 * What has the focus can go with a later answer, as a count that is none by then or a line that was dealt with. The focus
 * then goes on at the card's heading, before it falls to the document. While React changes the page it tells of no blur,
 * so what had the focus is still known afterwards.
 */
export function Card({ id, title, to, className = '', children }: { readonly id: string; readonly title: string; readonly to?: ReactNode; readonly className?: string; readonly children: ReactNode }): ReactElement {
  const heading = useRef<HTMLHeadingElement>(null);
  const focused = useRef<Element | null>(null);
  useLayoutEffect(() => {
    if (!focused.current || focused.current.isConnected) return;
    focused.current = null;
    /* Whoever left it behind and reads elsewhere is not moved there. */
    if (document.activeElement === document.body) heading.current?.focus({ preventScroll: true });
  });
  /* A window that is left tells of a blur too, and what had the focus has it still. */
  return (
    <section className={`ws-card ${className}`.trim()} aria-labelledby={id} onFocus={event => { focused.current = event.target; }}
      onBlur={event => { if (document.activeElement !== event.target) focused.current = null; }}>
      <div className="ws-card-head"><h2 className="ws-card-title" id={id} ref={heading} tabIndex={-1}>{title}</h2>{to}</div>
      {children}
    </section>
  );
}
const things = (count: number, one: string, more: string): string => `${count} ${count === 1 ? one : more}`;
/* Parts with none are left out: "1 critical, 5 serious". */
const listed = (parts: readonly (readonly [number, string])[]): string => parts.filter(([count]) => count).map(([count, what]) => `${count} ${what}`).join(', ');
const bySeverity = (counts: Readonly<Record<Severity, number>>): string => listed(SEVERITIES.map(severity => [counts[severity], severityLabel(severity).toLowerCase()] as const));

/* ---- Which days, and which repository ---------------------------------------------------------- */

const EVERY = 'every';
export interface Choice { readonly assetId: string; readonly fullName: string }

export function ViewBar({ view, repositories, onChange }: { readonly view: View; readonly repositories: readonly Choice[]; readonly onChange: (view: View) => void }): ReactElement {
  const id = useId();
  const isPlain = view.days === NO_VIEW.days && view.assetId === NO_VIEW.assetId;
  /* A repository that the address names and the list does not, or not yet: the page is of it all the same. */
  const isListed = view.assetId === null || repositories.some(one => one.assetId === view.assetId);
  return (
    <div className="ws-viewbar" role="group" aria-label="What the figures are of">
      <div className="ws-toggles" role="group" aria-label="Days">
        {WINDOWS.map(days => (
          <button key={days} type="button" className="ws-toggle" aria-pressed={view.days === days} onClick={() => onChange({ ...view, days })}>{days} days</button>
        ))}
      </div>
      <div className="ws-viewbar-repository">
        <label className="ws-sr" htmlFor={id}>Repository</label>
        <select id={id} className="ws-select" value={view.assetId ?? EVERY} onChange={event => onChange({ ...view, assetId: event.target.value === EVERY ? null : event.target.value })}>
          <option value={EVERY}>All repositories</option>
          {isListed || view.assetId === null ? null : <option value={view.assetId}>The repository in the address</option>}
          {repositories.map(one => <option key={one.assetId} value={one.assetId}>{one.fullName}</option>)}
        </select>
      </div>
      {/* It stays where it is with nothing to clear, so that pressing it moves neither the page nor the focus. */}
      <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={isPlain || undefined} onClick={() => { if (!isPlain) onChange(NO_VIEW); }}>Clear</button>
    </div>
  );
}

function momentOf(posture: Posture | null, isBusy: boolean): ReactNode {
  if (isBusy) return 'Reading…';
  return posture ? <>As of <When at={posture.asOf} />, {Intl.DateTimeFormat().resolvedOptions().timeZone} time</> : 'Not read';
}
/* The moment that every figure here is of, in whose time it is told, and the way to ask again, by the button that `button` holds. */
export function AsOf({ posture, held, again, button }: {
  readonly posture: Posture | null; readonly held: Pick<Held<unknown>, 'busy' | 'failed'>; readonly again: () => void; readonly button: RefObject<HTMLButtonElement | null>;
}): ReactElement {
  return (
    <>
      <div className="ws-fresh ws-asof">
        <p className="ws-row-meta" role="status">{momentOf(posture, held.busy)}</p>
        <button ref={button} type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label="Read again: the figures" aria-disabled={held.busy || undefined} onClick={() => { if (!held.busy) again(); }}>Read again</button>
      </div>
      {held.failed && posture ? <Callout tone="serious" alert><p className="ws-text">{held.failed} What is shown is of the moment above, and may no longer be so.</p></Callout> : null}
    </>
  );
}

/* ---- Where it stands ---------------------------------------------------------------------------- */

/* What is open by severity, each part as wide as its share: whole where it is confirmed, striped where it is still to be. */
function OpenSplit({ figures }: { readonly figures: OpenFigures }): ReactElement | null {
  if (!figures.open) return null;
  const parts = SEVERITIES.flatMap(severity => {
    const sure = figures.confirmedBySeverity[severity];
    return [{ severity, isSure: true, count: sure }, { severity, isSure: false, count: figures.bySeverity[severity] - sure }].filter(one => one.count);
  });
  return (
    <div className="ws-split-block">
      <div className="ws-split" aria-hidden="true">
        {parts.map(one => <span key={`${one.severity} ${String(one.isSure)}`} className="ws-split-part" data-severity={one.severity} data-sure={String(one.isSure)} style={{ flexGrow: one.count }} />)}
      </div>
      <p className="ws-row-meta ws-keys">
        <span><span className="ws-key-mark" data-key="sure" aria-hidden="true" />{figures.confirmed} confirmed</span>
        <span><span className="ws-key-mark" data-key="unsure" aria-hidden="true" />{things(figures.open - figures.confirmed, 'needs', 'need')} validation, however grave</span>
      </p>
    </div>
  );
}

/* A count that leads to what it counts; one of none leads nowhere, and one that is not known (null) is no nought. */
function Figure({ label, count, note, to, link }: { readonly label: ReactElement; readonly count: number | null; readonly note: string; readonly to: readonly [string, string]; readonly link: PageLinkOf }): ReactElement {
  const [address, name] = to;
  const said = count === null ? 'Not known' : count.toLocaleString('en');
  return (
    <li className="ws-figure" data-zero={count ? undefined : 'true'}>
      <span className="ws-figure-label">{label}</span>
      <span className="ws-figure-count" data-words={count === null ? 'true' : undefined}>{count ? link(address, said, `${said} ${name}`) : said}</span>
      <span className="ws-figure-note">{note}</span>
    </li>
  );
}

function dueNote({ open, overdue, soon, undated }: OpenFigures): string {
  if (undated === open) return 'The days to act are not known';
  const more = [soon ? `${soon} due soon` : '', undated ? `${undated} with no day known` : ''].filter(Boolean);
  return more.length ? more.join(', ') : `of ${open} open${overdue ? '' : ', none past its day'}`;
}

/* What is said of time is a clock in ink, never in a severity's tone: a day that has passed does not make a finding graver. */
const TIME: Look = Object.freeze({ tone: 'neutral', glyph: 'clock' });

export function PostureCard({ posture, view, rows, link }: Part): ReactElement {
  const figures = openFigures(posture);
  const coverage = coverageFigures(posture, rows);
  const said = [
    coverage.stale ? `${things(coverage.stale, 'result is', 'results are')} not current: each repository below says why.` : '',
    coverage.notCounted ? `${things(coverage.notCounted, 'repository is', 'repositories are')} not counted, as no longer selected or listed.` : '', posture.assetsTruncated ? 'Only the first 1,000 repositories are told of here.' : ''
  ].filter(Boolean);
  return (
    <Card id="wsOverviewPostureTitle" title="Security posture" className="ws-posture" to={link(findingsLink(view, {}), 'Open Findings')}>
      {coverage.withResult ? (
        <>
          <p className="ws-summary">{things(figures.open, 'open finding', 'open findings')} in {things(coverage.withResult, 'repository', 'repositories')} with a result{figures.decided ? `; ${figures.decided} decided` : ''}</p>
          <ul className="ws-figures" aria-label="Open findings">
            {SEVERITIES.map(severity => (
              <Figure key={severity} link={link} count={figures.bySeverity[severity]} label={<SeverityMark severity={severity} zero={!figures.bySeverity[severity]}>{severityLabel(severity)}</SeverityMark>}
                note={figures.bySeverity[severity] ? `${figures.confirmedBySeverity[severity]} confirmed` : 'None open'} to={[findingsLink(view, { severity }), `open, ${severityLabel(severity).toLowerCase()}: see them`]} />
            ))}
            {figures.open ? (
              <Figure link={link} count={figures.undated === figures.open ? null : figures.overdue} label={<StatusMark look={TIME}>Past due</StatusMark>} note={dueNote(figures)}
                to={[findingsLink(view, { due: 'overdue' }), 'open, past due: see them']} />
            ) : null}
          </ul>
          <OpenSplit figures={figures} />
        </>
      ) : (
        <p className="ws-text">
          {posture.assets.some(one => one.latestSucceeded) ? 'No repository that is selected and listed now has a result, so there is no figure to show. Earlier results are kept and not counted.'
            : 'Nothing has been read here yet, so there is no figure to show. That is not a clean result.'}
        </p>
      )}
      <CoverageSplit rows={rows} />
      {said.length ? <p className="ws-row-meta ws-noted"><ToneIcon glyph={TIME.glyph} /><span>{said.join(' ')}</span></p> : null}
    </Card>
  );
}

/* ---- What to look at first ------------------------------------------------------------------------ */

const ASKS: Look = Object.freeze({ tone: 'pending', glyph: 'alert' });

export function LookCard({ posture, view, rows, link }: Part): ReactElement {
  const items = lookFirst(posture, view, rows, formatInstant);
  return (
    <Card id="wsLookTitle" title="Look at first" className="ws-look">
      {items.length ? (
        <ol className="ws-looks">
          {items.map(one => (
            <li key={one.id} className="ws-look-item">
              <span className="ws-look-mark">{one.severity ? <SeverityMark severity={one.severity}><span className="ws-sr">{severityLabel(one.severity)}</span></SeverityMark> : <StatusMark look={ASKS}><span className="ws-sr">To do</span></StatusMark>}</span>
              <span className="ws-look-what">{link(one.to, one.title)}<span className="ws-row-meta">{one.why}</span></span>
            </li>
          ))}
        </ol>
      ) : <p className="ws-text ws-muted">Nothing of what was read asks for you first. How much was read is said under Security posture.</p>}
    </Card>
  );
}

/* ---- What changed ------------------------------------------------------------------------------------ */

const decidedNote = ({ accepted, falsePositive, reopened }: ChangeFigures): string => listed([[accepted, 'accepted as a risk'], [falsePositive, 'false positive'], [reopened, 'reopened']]) || 'No decision was made';

const leastOf = (isMore: boolean): string => (isMore ? 'At least ' : '');

export function ChangeCard({ posture, view, link }: Omit<Part, 'rows'>): ReactElement {
  const figures = changeFigures(posture);
  const least = leastOf(figures.atLeast);
  const fresh = figures.new.critical + figures.new.serious + figures.new.warning;
  return (
    <Card id="wsChangedTitle" title={`What changed in ${posture.days} days`} className="ws-changed" to={link(activityLink(view, 'scan'), 'Scans in Activity')}>
      <dl className="ws-stats ws-tiles">
        {figures.compared ? (
          <>
            <Stat label="New" detail={bySeverity(figures.new) || 'Never found before'}>{least}{fresh}</Stat>
            <Stat label="Back" detail="Found again after a time">{least}{figures.back}</Stat>
            <Stat label="No longer found" detail="Not the same as repaired">{figures.gone}</Stat>
          </>
        ) : null}
        <Stat label="Decided" detail={decidedNote(figures)}>{figures.accepted + figures.falsePositive + figures.reopened}</Stat>
      </dl>
      {figures.compared ? <ChangeChart bars={dayBars(posture)} /> : null}
      <p className="ws-text ws-muted">{changeSentence(figures)}</p>
    </Card>
  );
}

/* ---- What else is known ------------------------------------------------------------------------------- */

export function AdvisoryCard({ posture, view, rows, link }: Part): ReactElement {
  const figures = advisoryFigures(posture, rows);
  const least = leastOf(figures.atLeast);
  const inUse = rows.filter(one => one.known?.affected).length;
  return (
    <Card id="wsAdvisoriesTitle" title="Known advisories" to={link(dependenciesLink(view), 'Dependencies')}>
      {/* Where no package is known to have been compared with a feed, none named is not nothing found. */}
      {posture.advisories.feed?.takenAt && figures.isKnown ? (
        <dl className="ws-stats">
          <Stat label="Affected" detail={`${inUse ? `in ${things(inUse, 'repository', 'repositories')}; ` : ''}${figures.grave} rated critical or high`}>{least}{figures.affected}</Stat>
          <Stat label="Maybe affected" detail="The version is not certain">{least}{figures.possible}</Stat>
          <Stat label="Began" detail={`in ${posture.days} days; ${figures.ended} ended`}>{figures.begun}</Stat>
        </dl>
      ) : null}
      <p className="ws-text ws-muted">{feedSentence(posture, figures, formatInstant)}</p>
    </Card>
  );
}

export function AssuranceCard({ posture, view, link }: Omit<Part, 'rows'>): ReactElement {
  const figures = assuranceFigures(posture);
  const least = leastOf(figures.atLeast);
  const asked = posture.assurance.flatMap(one => (one.reviewedAt ? [one.reviewedAt] : [])).sort()[0];
  const never = posture.assurance.filter(one => !one.reviewedAt).length;
  const isWritten = posture.assurance.every(one => one.asked);
  /* Something changed under those that are asked about again: until they were, they neither stand nor are in doubt. */
  const { unasked } = figures;
  const isAsking = unasked === figures.all;
  const doubts = listed([[figures.failed, 'failed'], [figures.again, 'to check again']]);
  const words = listed([[figures.signed, 'as signed'], [figures.stated, 'by a record alone']]);
  return (
    <Card id="wsReliedTitle" title="Earlier results" to={link(assuranceLink(view), 'Assurance')}>
      {figures.all ? (
        <>
          <dl className="ws-stats">
            <Stat label="Still stand" detail={`of ${figures.all}${words ? `; ${words}` : ''}${unasked ? `; ${unasked} being asked about` : ''}`}>{isAsking ? 'Not known yet' : <>{least}{figures.holds}</>}</Stat>
            <Stat label="In doubt" detail={doubts || (unasked ? `${unasked} being asked about` : 'None failed or changed')}>{isAsking ? 'Not known yet' : <>{least}{figures.failed + figures.again}</>}</Stat>
            <Stat label="Not known" detail="Not seen, or not asked yet">{least}{figures.open}</Stat>
          </dl>
          <p className="ws-text ws-muted">
            {figures.atLeast ? `Of ${things(figures.repositories, 'repository', 'repositories')} alone: this answer has no room for the others. ` : ''}
            {asked ? <>Last asked about at <When at={asked} /> or later{never ? `; what was checked of ${things(never, 'repository', 'repositories')} was not asked about yet` : ''}.</> : 'They have not been asked about yet.'}{' '}
            What a record states was not checked here, signed or not.
          </p>
        </>
      ) : <p className="ws-text ws-muted">{isWritten ? 'No check has a result yet, so nothing can be relied on or not.' : 'Something was checked, and what that came to is being written down.'}</p>}
    </Card>
  );
}

export function FollowedCard({ posture, view, rows, link }: Part): ReactElement {
  const figures = followedFigures(posture, rows);
  const { scans } = posture;
  const [half, most] = [scans.p50Seconds, scans.p95Seconds];
  const waits = listed([[scans.running, 'running'], [scans.queued, 'waiting']]);
  const others = listed([[figures.paused, 'paused'], [figures.lost, 'ended on their own']]);
  return (
    <Card id="wsFollowedTitle" title="Automatic scans" to={link(reviewLink(view), 'Code review')}>
      <dl className="ws-stats">
        {posture.looks || !figures.active ? <Stat label="Followed" detail={`of ${figures.of} selected${others ? `; ${others}` : ''}`}>{figures.active}</Stat>
          : <Stat label="Followed" detail={`On for ${figures.active} of ${figures.of} selected${others ? `; ${others}` : ''}`}>None at present</Stat>}
        <Stat label="Results" detail={`in ${posture.days} days; ${listed([[scans.failed, 'failed'], [scans.stopped, 'stopped']]) || 'no scan failed'}`}>{scans.succeeded}</Stat>
        <Stat label="Half took at most" detail={most === null ? 'No scan finished' : `95 of 100: ${secondsText(most)}`}>{half === null ? 'Not known' : secondsText(half)}</Stat>
      </dl>
      <p className="ws-text ws-muted">{followedSentence(posture, figures, formatInstant)}{waits ? ` Now: ${waits}.` : ''}</p>
    </Card>
  );
}

/* ---- Each repository ------------------------------------------------------------------------------------ */

const NOTHING_COUNTED = 'No result, nothing counted';
/* The columns that count findings: each severity, and all that are open. */
const COUNTED_COLUMNS = [...SEVERITIES, 'open'].length;
/* Results that something has changed under are asked about again, and until they were none is said to stand: that is told as such, and not as none that stands. */
const reliedText = ({ relied }: PostureRow, isCut: boolean): string => {
  if (!relied) return isCut ? 'Not told here' : 'Nothing checked';
  const bad = relied.failed + relied.again;
  const all = bad + relied.holds + relied.unasked + relied.unknown;
  if (!all) return relied.asked ? 'Nothing checked' : 'Being written down';
  const asking = relied.unasked ? `${relied.unasked} ${UNASKED.label.toLowerCase()}` : '';
  if (relied.unasked === all) return asking;
  const words = `${relied.signed ? `, ${relied.signed} as signed` : ''}${relied.stated ? `, ${relied.stated} as stated` : ''}`;
  return `${bad ? `${bad} of ${all} cannot be relied on` : `${relied.holds} of ${all} stand${words}`}${asking ? `, ${asking}` : ''}`;
};
const advisoryText = ({ known }: PostureRow): string => {
  const named = known ? listed([[known.affected, 'named'], [known.possible, 'possible']]) : '';
  if (!known || (!named && known.compared === 'none')) return 'Not compared';
  return `${named && !known.all ? 'At least ' : ''}${named || 'None named'}${known.compared === 'all' ? '' : ', not all compared'}${known.current ? '' : ', not up to date'}`;
};

const ofRow = (row: PostureRow): View => ({ ...NO_VIEW, assetId: row.assetId });
/*
 * Where the latest scan stands, and of what the counts beside it are where that is not the whole of it: an earlier
 * result, or one that is not whole. That one leads to its scan, which says what was left out and why: files that it did
 * not reach, or, where it read every eligible one, another limit.
 */
function LatestScan({ row, link }: { readonly row: PostureRow; readonly link: PageLinkOf }): ReactElement {
  const { latest, result } = row;
  const toScan = (text: string): ReactElement | null => (result ? link(scanLink(row.assetId, result.scanId), text, `${text} in ${row.fullName}: see that scan`) : null);
  return (
    <span className="ws-cell-stack">
      <StatusMark look={assetStatusLook(row.status)}>{assetCoverageWord(row.status)}</StatusMark>
      {latest ? <span className="ws-row-meta"><When at={latest.requestedAt} /></span> : null}
      {row.stale.length ? <span className="ws-row-meta ws-stale">{staleLine(row.stale, 'Counted from an earlier scan')}</span> : null}
      {result?.finishedAt && result.scanId !== latest?.scanId ? <span className="ws-row-meta">Result of <When at={result.finishedAt} /></span> : null}
      {result && !row.complete ? (
        <span className="ws-row-meta">
          {result.coverage.read < result.coverage.eligible
            ? <>{result.coverage.read.toLocaleString('en')} of {result.coverage.eligible.toLocaleString('en')} eligible files read. {toScan('What it did not reach')} is not counted.</>
            : <>Every eligible file was read. {toScan('What else limits this result')}.</>}
        </span>
      ) : null}
    </span>
  );
}

export function RepositoryCard({ posture, rows, link }: Omit<Part, 'view'>): ReactElement {
  /* The ways to what is counted of one: each count, said with whose it is. */
  const open = (row: PostureRow, text: string): ReactElement => link(findingsLink(ofRow(row), {}), text, `${text}${text.endsWith('open') ? '' : ' open'} in ${row.fullName}: see them`);
  const named = (row: PostureRow, text = advisoryText(row)): ReactNode => (row.known ? link(dependenciesLink(ofRow(row)), text, `${text}, advisories in ${row.fullName}: see its dependencies`) : text);
  const relied = (row: PostureRow, text = reliedText(row, posture.assuranceTruncated)): ReactNode => (row.result ? link(assuranceLink(ofRow(row)), text, `${text}, earlier results of ${row.fullName}: see them`) : text);
  return (
    <Card id="wsReposTitle" title="Open findings by repository" to={link('/workspace/assets', 'All assets')}>
      <table className="ws-table ws-table-tight ws-only-wide">
        <caption className="ws-sr">Each selected repository, the gravest first: where its latest scan stands, what is open at its latest result, and what is known of its packages and earlier results</caption>
        <thead>
          <tr>
            <th scope="col">Repository</th><th scope="col">Latest scan</th>
            {SEVERITIES.map(severity => <th key={severity} scope="col" className="ws-num">{severityLabel(severity)}</th>)}
            <th scope="col" className="ws-num">Open</th><th scope="col">Advisories</th><th scope="col">Earlier results</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(row => (
            <tr key={row.assetId}>
              <th scope="row"><RepoName name={row.fullName} /></th>
              <td><LatestScan row={row} link={link} /></td>
              {row.open ? (
                <>
                  {SEVERITIES.map(severity => <td key={severity} className="ws-num"><SeverityMark severity={severity} zero={!row.open?.[severity]}>{row.open?.[severity]}</SeverityMark></td>)}
                  <td className="ws-num">{row.openTotal ? open(row, String(row.openTotal)) : 0}{row.overdue ? <span className="ws-row-meta ws-under">{row.overdue} past due</span> : null}</td>
                </>
              ) : <td colSpan={COUNTED_COLUMNS} className="ws-muted">{NOTHING_COUNTED}</td>}
              <td className="ws-row-meta">{named(row)}</td><td className="ws-row-meta">{relied(row)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <ul className="ws-cards ws-only-narrow" aria-label="Open findings by repository">
        {rows.map(row => (
          <li key={row.assetId} className="ws-mini">
            <p className="ws-row-title"><RepoName name={row.fullName} /></p>
            <LatestScan row={row} link={link} />
            {row.open ? (
              <p className="ws-mini-counts">
                {row.openTotal ? open(row, `${row.openTotal} open`) : <span>None open</span>}
                {/* The card has no column heads, so each count says its severity to a screen reader; the shape says it to the eye. */}
                {SEVERITIES.map(severity => (
                  <SeverityMark key={severity} severity={severity} zero={!row.open?.[severity]}>{row.open?.[severity]}<span className="ws-sr"> {severityLabel(severity).toLowerCase()}</span></SeverityMark>
                ))}
                {row.overdue ? <span className="ws-row-meta">{row.overdue} past due</span> : null}
              </p>
            ) : <p className="ws-row-meta">{NOTHING_COUNTED}.</p>}
            <p className="ws-row-meta">Advisories: {named(row, advisoryText(row).toLowerCase())}. Earlier results: {relied(row, reliedText(row, posture.assuranceTruncated).toLowerCase())}.</p>
          </li>
        ))}
      </ul>
    </Card>
  );
}

/* ---- How the figures are counted -------------------------------------------------------------------------- */

export function HowCounted(): ReactElement {
  return (
    <details className="ws-commit ws-how">
      <summary>How these figures are counted</summary>
      <p className="ws-text ws-muted">All of them are of one moment and of repositories that are selected and still listed. None is a score, and nothing here adds them up.</p>
      <dl className="ws-metrics">
        {METRICS.map(one => (
          <div key={one.name} className="ws-metric">
            <dt>{one.name}</dt>
            <dd>{one.counts}</dd>
            <dd><b>Out of:</b> {one.outOf}</dd>
            <dd><b>When:</b> {one.when}</dd>
            <dd><b>Does not say:</b> {one.not}</dd>
          </div>
        ))}
      </dl>
    </details>
  );
}
