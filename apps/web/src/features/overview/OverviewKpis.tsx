/*
 * The six figures at the head of the first page (NX-9). Each tile is one link to what it counts, with one name for a
 * screen reader; what the figure means is behind a button of its own. A figure says how it was only where the same
 * repositories can be compared, up and down without a colour, and what it is out of. One that is not known says so.
 */
import type { ReactElement, ReactNode } from 'react';

import { Parts, Spark } from '../../components/charts/marks.tsx';
import { About } from '../../components/controls.tsx';
import type { PageLinkOf } from '../assets/AssetPages.tsx';
import { SeverityMark } from '../code-security/FindingsPage.tsx';
import { severityLabel } from '../code-security/scan-model.ts';
import type { Severity } from '../code-security/scan-model.ts';
import { severityChoice } from '../code-security/standing-model.ts';
import { MetricText, NotNarrowed } from './Panel.tsx';
import type { PanelProps } from './Panel.tsx';
import { agoText, backlogOf, backlogTotal, coverageOf, happenedIn, isDrawable, lifeOf, matchesOf, newDifference, openDifference, recalledOf } from './overview-figures.ts';
import type { Difference, History } from './overview-figures.ts';
import { isBySeverity, kindsText, openLink, scansLink, severitiesText } from './overview-view.ts';
import { advisoryFigures, assuranceFigures, assuranceLink, dependenciesLink, openFigures, reviewLink } from './posture-model.ts';
import type { MetricName, Posture } from './posture-model.ts';

const count = (value: number): string => value.toLocaleString('en');
/* How old the feed is by what these repositories were compared with; where that was nothing, how long ago it was taken. */
function feedAge({ advisories: { feed }, asOf }: Posture): string {
  if (!feed?.takenAt) return 'No feed was taken';
  return feed.asOf ? `Feed ${agoText(feed.asOf, asOf)} old` : `Feed taken ${agoText(feed.takenAt, asOf)} ago`;
}
interface TileProps {
  readonly label: string; readonly metric: MetricName; readonly link: PageLinkOf;
  /* The figure, null where it is not known; whether it is at least that; and what it is a part of where that belongs to it. */
  readonly value: number | null; readonly isAtLeast?: boolean; readonly of?: number;
  readonly change: ReactNode; readonly note: ReactNode; readonly drawing?: ReactNode;
  readonly to: string; readonly see: string;
}
function Tile({ label, metric, link, value, isAtLeast = false, of, change, note, drawing, to, see }: TileProps): ReactElement {
  const whole = of === undefined ? '' : ` of ${count(of)}`;
  const said = value === null ? 'unknown' : `${isAtLeast ? 'at least ' : ''}${count(value)}${whole}`;
  const figure = value === null ? <span className="ws-kpi-figure" data-words="">Unknown</span> : (
    <span className="ws-kpi-figure">{isAtLeast ? <small>at least </small> : null}{count(value)}{whole ? <small>/{count(of ?? 0)}</small> : null}</span>
  );
  return (
    <li className="ws-kpi" data-none={value ? undefined : ''}>
      <p className="ws-kpi-label">{label}</p>
      <About of={label}><MetricText names={[metric]} /></About>
      <div className="ws-kpi-main">{link(to, figure, `${label}: ${said}. ${see}`, 'ws-kpi-link')}{drawing}</div>
      <p className="ws-kpi-change">{change}</p>
      <p className="ws-kpi-note">{note}</p>
    </li>
  );
}

/* How much more or less there is than there was, by an arrow and in words, and never by a colour: fewer findings are not always good news. */
function Change({ difference, than }: { readonly difference: Difference | null; readonly than: string }): ReactElement {
  if (!difference) return <>No comparison</>;
  const { by } = difference;
  if (!by) return <>No change {than}</>;
  return <><span aria-hidden="true">{by > 0 ? '↑' : '↓'} </span>{count(Math.abs(by))}<span className="ws-sr"> {by > 0 ? 'more' : 'fewer'}</span> {than}</>;
}
const NO_HISTORY = 'History unavailable';
const NOT_KEPT = 'No history yet';
const GRAVE: readonly Severity[] = Object.freeze(['critical', 'serious']);
function drawn(history: History | null, valuesOf: (history: History) => readonly (number | null)[], isCounted = false): ReactElement | null {
  const values = history ? valuesOf(history) : [];
  return isDrawable(values) ? <Spark values={values} isCounted={isCounted} /> : null;
}

export function Kpis({ posture, view, rows, history, link, today }: PanelProps & { readonly today: string }): ReactElement {
  const open = openFigures(posture);
  const kind = { severities: isBySeverity(view) ? view.severities : GRAVE, verdict: view.verdict };
  const happened = happenedIn(posture, view, history);
  const { within } = happened;
  const coverage = coverageOf(posture, rows, view);
  const advisories = advisoryFigures(posture, rows);
  /* One advisory may name several repositories, so those of an account are counted by the service and not by adding up its rows. */
  const matches = history ? matchesOf(history.trends).at(-1) ?? null : null;
  const named = view.account === null ? advisories.affected : matches;
  const assurance = assuranceFigures(posture);
  const { feed } = posture.advisories;
  const unknown = history ? NOT_KEPT : NO_HISTORY;
  const inPeriod = (value: number | null, said: (value: number) => string): string => (value === null ? unknown : `${said(value)} ${within}`);
  const undated = open.open > 0 && open.undated === open.open;
  return (
    <div className="ws-kpis-block">
      <ul className="ws-kpis" aria-label="Key figures">
        <Tile label={`${severitiesText(kind.severities)} open`} metric="Open findings" link={link} value={kind.severities.reduce((sum, one) => sum + open.bySeverity[one], 0)}
          change={history ? <Change difference={openDifference(history.trends, kind)} than={within} /> : NO_HISTORY}
          note={<>{kind.severities.map(one => <SeverityMark key={one} severity={one} zero={!open.bySeverity[one]}>{open.bySeverity[one]}<span className="ws-sr"> {severityLabel(one).toLowerCase()}</span></SeverityMark>)}<span>of {count(open.open)} open</span></>}
          drawing={drawn(history, ({ trends }) => backlogOf(trends, kind).map(backlogTotal))} to={openLink(view, { severity: severityChoice(kind.severities) })} see="See these findings" />
        <Tile label="New in period" metric="Finding lifecycle" link={link} value={happened.fresh} isAtLeast={history?.trends.changesCut ?? posture.changes.movedTruncated}
          change={history ? <Change difference={newDifference(history.trends, view)} than={`vs ${history.before}`} /> : NO_HISTORY}
          note={happened.back === null ? 'Reappeared: unknown' : `${count(happened.back)} reappeared`}
          drawing={drawn(history, ({ trends }) => lifeOf(trends, view).map(one => one && (one.compared ? one.new : null)), true)} to={scansLink(view, today)} see="See the scans that found them" />
        <Tile label="Overdue" metric="Overdue" link={link} value={undated ? null : open.overdue} change={undated ? 'No days to act are known' : `${count(open.soon)} due soon`}
          note={open.undated && !undated ? `of ${count(open.open)} open, ${count(open.undated)} undated` : `of ${count(open.open)} open`} to={openLink(view, { due: 'overdue' })} see="See these findings" />
        <Tile label="Repositories covered" metric="Repositories covered" link={link} value={coverage.complete} of={coverage.repositories}
          change={`${count(coverage.files.read)} of ${count(coverage.files.eligible)} files`} note={coverage.notCurrent ? `${count(coverage.notCurrent)} not current` : 'All current'}
          drawing={<span className="ws-kpi-parts"><Parts of={coverage.repositories} parts={[{ key: 'complete', count: coverage.complete, fill: 'ink' }, { key: 'partial', count: coverage.partial, fill: 'ink', texture: 'striped' }]} /></span>}
          to={reviewLink(view)} see="See Code review" />
        <Tile label="Advisory matches" metric="Advisory matches" link={link} value={feed?.takenAt && advisories.isKnown ? named : null} isAtLeast={advisories.atLeast}
          change={happened.began === null || happened.ended === null ? unknown : `+${count(happened.began)} −${count(happened.ended)} ${within}`} note={feedAge(posture)}
          drawing={drawn(history, ({ trends }) => matchesOf(trends))} to={dependenciesLink(view)} see="See Dependencies" />
        <Tile label="Requalification required" metric="Current assurance" link={link} value={assurance.all ? assurance.again : null} isAtLeast={assurance.atLeast}
          change={inPeriod(happened.recalled, value => `${count(value)} recalled`)} note={assurance.all ? `of ${count(assurance.all)} results` : 'Nothing was checked yet'}
          drawing={drawn(history, ({ trends }) => recalledOf(trends), true)} to={assuranceLink(view, 'again')} see="See them in Assurance" />
      </ul>
      <NotNarrowed by={kindsText(view)} what="Coverage, advisories and assurance" />
    </div>
  );
}
