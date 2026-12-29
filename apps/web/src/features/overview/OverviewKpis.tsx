/*
 * The six figures at the head of the first page (NX-9). Each tile is one link to what it counts, with one name for a
 * screen reader; what the figure means is behind a button of its own. A figure says how it was only where the same
 * repositories can be compared, up and down without a colour, and what it is out of. One that is not known says so.
 */
import type { ReactElement, ReactNode } from 'react';

import { Parts, Spark } from '../../components/charts/marks.tsx';
import type { PageLinkOf } from '../assets/AssetPages.tsx';
import { SeverityMark } from '../code-security/FindingsPage.tsx';
import { severityLabel } from '../code-security/scan-model.ts';
import type { Severity } from '../code-security/scan-model.ts';
import { severityChoice } from '../code-security/standing-model.ts';
import { MetricText, NotNarrowed } from './Panel.tsx';
import type { PanelProps } from './Panel.tsx';
import { Tile as Figure, count } from './Tile.tsx';
import type { TileProps } from './Tile.tsx';
import { agoText, backlogOf, backlogTotal, coverageOf, filesText, happenedIn, isDrawable, lifeKnown, lifeOf, matchesOf, newDifference, openDifference, recalledOf, sinceText } from './overview-figures.ts';
import type { Difference, History } from './overview-figures.ts';
import { isBySeverity, kindsText, openLink, scansLink, severitiesText } from './overview-view.ts';
import { advisoryFigures, assuranceFigures, assuranceLink, dependenciesLink, openFigures, repositories, reviewLink } from './posture-model.ts';
import type { MetricName, Posture } from './posture-model.ts';

/* How old the feed is by what these repositories were compared with; where that was nothing, how long ago it was taken. */
function feedAge({ advisories: { feed }, asOf }: Posture): string {
  if (!feed?.takenAt) return 'No feed was taken';
  return feed.asOf ? `Feed ${agoText(feed.asOf, asOf)} old` : `Feed taken ${agoText(feed.takenAt, asOf)} ago`;
}
type MetricProps = Omit<TileProps, 'about' | 'opens'> & { readonly metric: MetricName; readonly link: PageLinkOf; readonly to: string };
const Tile = ({ metric, link, to, ...figure }: MetricProps): ReactElement =>
  <Figure {...figure} about={<MetricText names={[metric]} />} opens={(shown, name, className) => link(to, shown, name, className)} />;

/* How much more or less there is than there was, by an arrow and in words, and never by a colour: fewer findings are not always good news. In how many repositories is said where that is not all `of` those that the figure above it is of. */
function Change({ difference, than, of }: { readonly difference: Difference | null; readonly than: string; readonly of: number }): ReactElement {
  if (!difference) return <>No comparison</>;
  const { by } = difference;
  const where = difference.repositories < of ? `${than}, in ${repositories(difference.repositories)}` : than;
  if (!by) return <>No change {where}</>;
  return <><span aria-hidden="true">{by > 0 ? '↑' : '↓'} </span>{count(Math.abs(by))}<span className="ws-sr"> {by > 0 ? 'more' : 'fewer'}</span> {where}</>;
}
const NO_HISTORY = 'History unavailable';
const NOT_KEPT = 'No history yet';
const GRAVE: readonly Severity[] = Object.freeze(['critical', 'serious']);
function drawn(history: History | null, valuesOf: (history: History) => readonly (number | null)[], isCounted = false): ReactElement | null {
  const values = history ? valuesOf(history) : [];
  return isDrawable(values) ? <Spark values={values} isCounted={isCounted} /> : null;
}

export function Kpis({ posture, view, rows, history, named, link, today }: PanelProps & { readonly today: string }): ReactElement {
  const open = openFigures(posture);
  const kind = { severities: isBySeverity(view) ? view.severities : GRAVE, verdict: view.verdict };
  const happened = happenedIn(posture, view, history);
  const { within } = happened;
  const coverage = coverageOf(posture, rows, view);
  const { feed } = posture.advisories;
  const advisories = advisoryFigures(posture, rows, named ?? []);
  /* What came and went is no more known than what there is: where nothing was compared, none of the three is. */
  const isCompared = Boolean(feed?.takenAt) && advisories.isKnown;
  const advised = (history && sinceText(history, history.trends.advisoriesFrom)) ?? within;
  const assurance = assuranceFigures(posture);
  /* Of a result that is still to be asked about again nobody knows whether it stands: how many those are is said, and where it is all of them there is no figure. */
  const pending = assurance.unasked ? `${count(assurance.unasked)} pending reassessment` : null;
  const isAsked = assurance.unasked < assurance.all;
  const unknown = history ? NOT_KEPT : NO_HISTORY;
  const inPeriod = (value: number | null, said: (value: number) => string): string => (value === null ? unknown : `${said(value)} ${within}`);
  const cameAndWent = happened.began === null || happened.ended === null ? unknown : `+${count(happened.began)} −${count(happened.ended)} ${advised}`;
  return (
    <div className="ws-kpis-block">
      <ul className="ws-kpis" aria-label="Key figures">
        <Tile label={`${severitiesText(kind.severities)} open`} metric="Open findings" link={link} value={kind.severities.reduce((sum, one) => sum + open.bySeverity[one], 0)}
          change={history ? <Change difference={openDifference(history.trends, kind)} than={within} of={rows.filter(one => one.result).length} /> : NO_HISTORY}
          note={<>{kind.severities.map(one => <SeverityMark key={one} severity={one} zero={!open.bySeverity[one]}>{open.bySeverity[one]}<span className="ws-sr"> {severityLabel(one).toLowerCase()}</span></SeverityMark>)}<span>of {count(open.open)} open</span></>}
          drawing={drawn(history, ({ trends }) => backlogOf(trends, kind).map(backlogTotal))} to={openLink(view, { severity: severityChoice(kind.severities) })} see="See these findings" />
        <Tile label="New in period" metric="Finding lifecycle" link={link} value={happened.fresh} isAtLeast={history?.trends.changesCut ?? posture.changes.movedTruncated}
          change={history ? <Change difference={newDifference(history.trends, view)} than={`vs ${history.before}`} of={history.trends.scope.withResult} /> : NO_HISTORY}
          note={happened.back === null ? 'Reappeared: unknown' : `${count(happened.back)} reappeared`}
          drawing={drawn(history, ({ trends }) => lifeOf(trends, view).map(one => one && lifeKnown(one, trends.changesCut).new), true)} to={scansLink(view, today)} see="See the scans that found them" />
        <Tile label="Overdue" metric="Overdue" link={link} value={open.overdue} change={open.soon === null ? 'No days to act are known' : `${count(open.soon)} due soon`}
          note={open.undated && open.soon !== null ? `of ${count(open.open)} open, ${count(open.undated)} undated` : `of ${count(open.open)} open`} to={openLink(view, { due: 'overdue' })} see="See these findings" />
        <Tile label="Repositories covered" metric="Repositories covered" link={link} value={coverage.complete} of={coverage.repositories}
          change={filesText(coverage, ' files') ?? 'Files read: unknown'} note={coverage.notCurrent ? `${count(coverage.notCurrent)} not current` : 'All current'}
          drawing={<span className="ws-kpi-parts"><Parts of={coverage.repositories} parts={[{ key: 'complete', count: coverage.complete, fill: 'ink' }, { key: 'partial', count: coverage.partial, fill: 'ink', texture: 'striped' }]} /></span>}
          to={reviewLink(view)} see="See Code review" />
        <Tile label="Advisory matches" metric="Advisory matches" link={link} value={isCompared && named ? advisories.affected : null} isAtLeast={advisories.atLeast}
          change={isCompared ? cameAndWent : 'None known to be compared'} note={feedAge(posture)}
          drawing={isCompared ? drawn(history, ({ trends }) => matchesOf(trends)) : null} to={dependenciesLink(view)} see="See Dependencies" />
        <Tile label="Requalification required" metric="Current assurance" link={link} value={isAsked ? assurance.again : null} isAtLeast={assurance.atLeast}
          change={inPeriod(happened.recalled, value => `${count(value)} recalled`)} note={assurance.all ? [`of ${count(assurance.all)} results`, pending].filter(Boolean).join(', ') : 'Nothing was checked yet'}
          drawing={drawn(history, ({ trends }) => recalledOf(trends), true)} to={assuranceLink(view, 'again')} see="See them in Assurance" />
      </ul>
      <NotNarrowed by={kindsText(view)} what="Coverage, advisories and assurance" />
    </div>
  );
}
