/*
 * The panels under the first page's trend (NX-9), each of one question: what to do first, how grave and how sure what
 * is open is, how much was read and how old that is, what advisories name, which earlier results stand, and whether
 * monitoring works. How sure is told by a texture and never by a colour (ADR-131), and a line that counts something
 * leads to it.
 */
import { useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { ColumnTable, Columns, Swatch } from '../../components/charts/Columns.tsx';
import type { ColumnBucket, Series } from '../../components/charts/Columns.tsx';
import { Parts, Range } from '../../components/charts/marks.tsx';
import type { Part } from '../../components/charts/marks.tsx';
import { Sheet } from '../../components/controls.tsx';
import { Stat, StatusMark, When, formatInstant } from '../assets/AssetPages.tsx';
import type { PageLinkOf } from '../assets/AssetPages.tsx';
import type { Look } from '../assets/assets-model.ts';
import { CoverageBar, PART_LOOKS, partWord } from '../code-security/AssetCoverage.tsx';
import { SeverityMark } from '../code-security/FindingsPage.tsx';
import { SEVERITIES, secondsText, severityLabel } from '../code-security/scan-model.ts';
import type { Severity } from '../code-security/scan-model.ts';
import { Line, NotNarrowed, Panel } from './Panel.tsx';
import type { PanelProps } from './Panel.tsx';
import { agoText, coverageOf, filesText, sinceText } from './overview-figures.ts';
import type { History } from './overview-figures.ts';
import { kindsText, openLink } from './overview-view.ts';
import { advisoryFigures, assuranceFigures, assuranceLink, dependenciesLink, feedSentence, followedFigures, followedSentence, lookFirst, openFigures, reasonText, reviewLink } from './posture-model.ts';
import type { LookItem } from './posture-model.ts';
import { COVERAGE_PARTS } from './workspace-overview.ts';
import type { CoveragePart } from './workspace-overview.ts';

const count = (value: number): string => value.toLocaleString('en');
const things = (value: number, one: string, more: string): string => `${count(value)} ${value === 1 ? one : more}`;

/* ---- What to do first ------------------------------------------------------------------------------------ */

const ASKS: Look = Object.freeze({ tone: 'serious', glyph: 'alert' });
function Actions({ items, asOf, link }: { readonly items: readonly LookItem[]; readonly asOf: string; readonly link: PageLinkOf }): ReactElement {
  return (
    <ol className="ws-todo">
      {items.map(({ id, title, why, severity, since, to }) => (
        <li key={id} className="ws-todo-item">
          <span className="ws-todo-mark">{severity ? <SeverityMark severity={severity}><span className="ws-sr">{severityLabel(severity)}</span></SeverityMark> : <StatusMark look={ASKS}><span className="ws-sr">To do</span></StatusMark>}</span>
          {link(to, title, `${title}, ${why}`, 'ws-todo-link')}
          <span className="ws-todo-why" aria-hidden="true">{why}</span>
          {since ? <span className="ws-todo-since"><span className="ws-sr">Since </span>{agoText(since, asOf)}</span> : null}
        </li>
      ))}
    </ol>
  );
}
/* As many as stand beside the chart without making the row higher than it. */
const SHOWN_ACTIONS = 7;
export function ActionsPanel({ posture, view, rows, link }: PanelProps): ReactElement {
  const [isOpen, setIsOpen] = useState(false);
  const items = lookFirst(posture, view, rows);
  const { open } = openFigures(posture);
  /* What the repository waives is open here until somebody decides about it, and an older result left it out. */
  const without = rows.filter(one => one.stale.includes('waived_not_listed')).length;
  const all = without ? 'No finding that is listed asks for action.' : 'Nothing that was read asks for action.';
  const none = `${kindsText(view) ? 'Nothing that was read of what is chosen asks for action.' : all}${without ? ` Findings waived in the code were left out in ${things(without, 'repository', 'repositories')}: a new scan lists them.` : ''}`;
  return (
    <Panel id="wsActionsTitle" title="Priority actions" className="ws-actions-card" end={items.length > SHOWN_ACTIONS ? (
      <button type="button" className="ws-reset" aria-haspopup="dialog" onClick={() => setIsOpen(true)}>View all<span className="ws-sr"> {items.length} priority actions</span></button>
    ) : null}>
      {items.length ? <Actions items={items.slice(0, SHOWN_ACTIONS)} asOf={posture.asOf} link={link} /> : (
        <p className="ws-text ws-muted">{open ? <>None of the gravest findings is of what is chosen. {link(openLink(view), `See all ${count(open)} in Findings`)}</> : none}</p>
      )}
      <NotNarrowed by={view.account ? 'account' : null} what="Advisories and monitoring are left out: they" />
      <Sheet isOpen={isOpen} title={`Priority actions (${items.length})`} onClose={() => setIsOpen(false)}>
        <Actions items={items} asOf={posture.asOf} link={link} />
        {open ? <p className="ws-text">{link(openLink(view), `All ${things(open, 'open finding', 'open findings')}`)}</p> : null}
      </Sheet>
    </Panel>
  );
}

/* ---- How grave and how sure ------------------------------------------------------------------------------- */

export function SeverityPanel({ posture, view, link }: PanelProps): ReactElement {
  const { bySeverity, confirmedBySeverity, open, confirmed, decided, overdue, soon, undated } = openFigures(posture);
  const most = Math.max(...SEVERITIES.map(one => bySeverity[one]));
  const partsOf = (severity: Severity): readonly Part[] => [
    { key: 'sure', count: confirmedBySeverity[severity], fill: severity }, { key: 'unsure', count: bySeverity[severity] - confirmedBySeverity[severity], fill: severity, texture: 'striped' }
  ];
  const see = (value: number, to: string, name: string): ReactNode => (value ? link(to, count(value), `${count(value)} ${name}: see them`, 'ws-line-link') : 0);
  /* By the day to act: beside it, of how many no such day is known. */
  const dated = (value: number | null, to: string, name: string): ReactNode => (value === null ? 'Unknown' : <>{see(value, to, name)}{undated ? <small>, {count(undated)} undated</small> : null}</>);
  return (
    <Panel id="wsSeverityTitle" title="Open by severity and validation" metrics={['Open findings']} end={<span className="ws-card-meta">{count(open)} open</span>}>
      <ul className="ws-lines ws-lines-bars">
        {/* One that the page is not of is not said to have none. */}
        {SEVERITIES.filter(one => !view.severities.length || view.severities.includes(one)).map(severity => (
          <Line key={severity} mark={<SeverityMark severity={severity} zero={!bySeverity[severity]}>{severityLabel(severity)}</SeverityMark>} label={null} parts={partsOf(severity)} of={most} isNone={!bySeverity[severity]}>
            {see(bySeverity[severity], openLink(view, { severity }), `open, ${severityLabel(severity).toLowerCase()}`)}
          </Line>
        ))}
      </ul>
      <ul className="ws-lines">
        {view.verdict === 'needs-validation' ? null : <Line mark={<Swatch fill="ink" />} label="Confirmed" isNone={!confirmed}>{see(confirmed, openLink(view, { verdict: 'confirmed' }), 'open and confirmed')}</Line>}
        {view.verdict === 'confirmed' ? null : <Line mark={<Swatch fill="ink" texture="striped" />} label="Needs validation" isNone={open === confirmed}>{see(open - confirmed, openLink(view, { verdict: 'needs-validation' }), 'open, need validation')}</Line>}
        <Line mark={null} label="Overdue" isNone={!overdue}>{dated(overdue, openLink(view, { due: 'overdue' }), 'open and overdue')}</Line>
        <Line mark={null} label="Due soon" isNone={!soon}>{dated(soon, openLink(view, { due: 'due_soon' }), 'open and due soon')}</Line>
        <Line mark={null} label="Decided, not counted as open" isNone={!decided}>{count(decided)}</Line>
      </ul>
    </Panel>
  );
}

/* ---- How much was read, and how old that is ------------------------------------------------------------------ */

const ageWord = (upToDays: number | null, before: number): string => {
  if (upToDays === null) return `over ${before} days`;
  return upToDays === 1 ? 'within a day' : `within ${upToDays} days`;
};
export function CoveragePanel({ posture, view, rows, link, onPart }: PanelProps & { readonly onPart: (part: CoveragePart) => void }): ReactElement {
  const coverage = coverageOf(posture, rows, view);
  const { ages, current, notCurrent } = coverage;
  return (
    <Panel id="wsCoverageTitle" title="Coverage and freshness" metrics={['Repositories covered']} end={link(reviewLink(view), 'Code review')}>
      <CoverageBar counts={coverage} />
      <ul className="ws-lines">
        {COVERAGE_PARTS.map(part => (
          <Line key={part} mark={<StatusMark look={PART_LOOKS[part]}>{partWord(part)}</StatusMark>} label={null} isNone={!coverage[part]}>
            {coverage[part] ? <button type="button" className="ws-line-link" aria-label={`${coverage[part]} ${partWord(part).toLowerCase()}: show them below`} onClick={() => onPart(part)}>{coverage[part]}</button> : 0}
          </Line>
        ))}
        <Line mark={null} label="Eligible files read">{filesText(coverage) ?? 'Unknown'}</Line>
        <Line mark={null} label="Results not current" isNone={!notCurrent}>{count(notCurrent)} of {count(current + notCurrent)}</Line>
      </ul>
      <p className="ws-row-meta">Latest results: {ages.flatMap((one, at) => (one.count ? [`${one.count} ${ageWord(one.upToDays, ages[at - 1]?.upToDays ?? 0)}`] : [])).join(', ') || 'none yet'}.</p>
      <NotNarrowed by={kindsText(view)} />
    </Panel>
  );
}

/* ---- What advisories name ------------------------------------------------------------------------------------- */

const RATINGS = Object.freeze(['critical', 'high', 'moderate', 'low'] as const);
const ratingWord = (rating: string | null): string => (rating ? `${rating.charAt(0).toUpperCase()}${rating.slice(1)}` : 'Not rated');
export function AdvisoryPanel({ posture, view, rows, named, link }: PanelProps): ReactElement {
  const figures = advisoryFigures(posture, rows, named ?? []);
  const { feed } = posture.advisories;
  const of = (rating: string | null): { readonly affected: number; readonly possible: number } => named?.find(one => one.severity === rating) ?? { affected: 0, possible: 0 };
  const other = named?.filter(one => !RATINGS.some(rating => rating === one.severity)) ?? [];
  const lines = [...RATINGS.map(rating => ({ rating, ...of(rating) })), ...other.map(one => ({ rating: null, affected: one.affected, possible: one.possible }))];
  const most = Math.max(1, ...lines.map(one => one.affected + one.possible));
  const { components } = posture;
  /* Named as affected or as possibly so. */
  const versions = components ? components.affected + components.possible : 0;
  const isShown = Boolean(feed?.takenAt) && figures.isKnown && named !== null;
  /* While no package is compared with the feed as it is now, the figures are by the one before, or by none. */
  const isBehind = !figures.asked && figures.empty < figures.of;
  const isOff = feed !== null && (feed.problem !== null || feed.old || !feed.lookedAt || isBehind);
  const why = feed?.takenAt && !named ? 'Unknown: the matches of one account are told only where its history can be read and the period ends today.' : feedSentence(posture, figures, formatInstant);
  return (
    <Panel id="wsAdvisoriesTitle" title="Advisory impact" metrics={['Advisory matches']} about={<p>{feedSentence(posture, figures, formatInstant)}</p>} end={link(dependenciesLink(view), 'Dependencies')}>
      {isShown ? (
        <ul className="ws-lines ws-lines-bars">
          {lines.map(({ rating, affected, possible }) => (
            <Line key={rating ?? 'none'} mark={<span className="ws-rating" data-severity={rating ?? 'none'} aria-hidden="true" />} label={ratingWord(rating)} isNone={!affected && !possible} of={most}
              parts={[{ key: 'affected', count: affected, fill: rating ?? 'none' }, { key: 'possible', count: possible, fill: rating ?? 'none', texture: 'striped' }]}>
              {count(affected)}{possible ? <small> +{count(possible)}<span className="ws-sr"> possibly</span></small> : null}
            </Line>
          ))}
        </ul>
      ) : <p className="ws-text ws-muted">{why}</p>}
      <ul className="ws-lines">
        {/* Where nobody compared anything there is nothing to count, and 0 would read as none. A direct one is named, for certain or not; a fix is told of those affected alone. */}
        {isShown && components && view.account === null ? (
          <>
            <Line mark={null} label="Versions named" isNone={!versions}>{count(versions)}</Line>
            {versions ? <Line mark={null} label="Direct dependencies" isNone={!components.direct}>{count(components.direct)} of {count(versions)}</Line> : null}
            {components.affected ? <Line mark={null} label="Affected, with a published fix" isNone={!components.fixable}>{count(components.fixable)} of {count(components.affected)}</Line> : null}
          </>
        ) : null}
        {feed?.asOf ? <Line mark={null} label="Feed as of">{agoText(feed.asOf, posture.asOf)} ago{feed.old ? ', over a week old' : ''}</Line> : null}
        {isShown ? <Line mark={null} label="Repositories compared">{count(figures.asked)} of {count(figures.of)}{figures.partly ? `, ${count(figures.partly)} in part` : ''}{figures.earlier ? `, ${count(figures.earlier)} by an earlier scan` : ''}{figures.empty ? `, ${count(figures.empty)} with no package` : ''}</Line> : null}
      </ul>
      {isShown && figures.atLeast ? <p className="ws-row-meta">At least: more was found in a repository than is kept.</p> : null}
      {/* A feed that something is wrong with is said to be so beside its figures. */}
      {isOff && isShown ? <p className="ws-row-meta">{feedSentence(posture, figures, formatInstant)}</p> : null}
      <NotNarrowed by={kindsText(view)} />
    </Panel>
  );
}

/* ---- Small columns under a figure --------------------------------------------------------------------------------- */

function SmallChart<K extends string>({ name, series, history, valuesOf }: {
  readonly name: string; readonly series: readonly Series<K>[]; readonly history: History; readonly valuesOf: (at: number) => ColumnBucket<K>['values'];
}): ReactElement {
  const buckets = history.names.map((one, at): ColumnBucket<K> => ({ ...one, values: valuesOf(at) }));
  return (
    <div className="ws-small-chart">
      <p className="ws-keys">{series.map(one => <span key={one.key}><Swatch fill={one.fill} texture={one.texture} />{one.label}</span>)}</p>
      <Columns name={name} series={series} off={NONE} buckets={buckets} />
      <ColumnTable caption={name} first={history.trends.bucket === 'week' ? 'Week' : 'Day'} series={series} buckets={buckets} noteHead={null} />
    </div>
  );
}
const NONE: ReadonlySet<never> = new Set();
const NoTrend = (): ReactElement => <p className="ws-row-meta">History unavailable. What stands now is above.</p>;

/* ---- Which earlier results stand ------------------------------------------------------------------------------------ */

const REVIEWED: readonly Series<'restored' | 'recalled'>[] = [{ key: 'restored', label: 'Restored', side: 'up', fill: 'appeared' }, { key: 'recalled', label: 'Recalled', side: 'down', fill: 'ended' }];
export function AssurancePanel({ posture, view, history, link }: PanelProps): ReactElement {
  const figures = assuranceFigures(posture);
  const { all, holds, stated, signed, failed, again, open, unasked, atLeast } = figures;
  const asked = posture.assurance.flatMap(one => (one.reviewedAt ? [one.reviewedAt] : [])).sort();
  const never = asked.length ? 'Not all reassessed yet.' : 'Not reassessed yet.';
  /* Until any is asked about again, nobody knows how many of them stand no more, or failed. */
  const isAsked = unasked < all;
  const lines = [
    { key: 'holds', label: 'Current, checked here', value: holds - stated - signed, draw: { fill: 'ink' }, state: 'holds' },
    { key: 'signed', label: 'Current, signed', value: signed, draw: { fill: 'ink', texture: 'dashed' }, state: 'signed' },
    { key: 'stated', label: 'Current, author-stated', value: stated, draw: { fill: 'ink', texture: 'dotted' }, state: 'stated' },
    { key: 'again', label: 'Requalification required', value: isAsked ? again : null, draw: { fill: 'ink', texture: 'striped' }, state: 'again' },
    /* The answer does not tell a failure that a record states from one that was found here, so neither is said of it alone. */
    { key: 'failed', label: 'Failed, checked or stated', value: isAsked ? failed : null, draw: { fill: 'track' }, state: 'failed' },
    { key: 'unknown', label: 'Unknown', value: open, draw: { fill: 'ink', texture: 'outline' }, state: 'unknown' }
  ] as const;
  return (
    <Panel id="wsAssuranceTitle" title="Assurance" className="ws-tall" metrics={['Current assurance']} end={link(assuranceLink(view), 'All results')}>
      {all ? (
        <>
          <Parts parts={lines.map(({ key, value, draw }) => ({ key, count: value ?? 0, ...draw }))} />
          <ul className="ws-lines ws-lines-two">
            {lines.map(({ key, label, value, draw, state }) => (
              <Line key={key} mark={<Swatch fill={draw.fill} texture={'texture' in draw ? draw.texture : undefined} />} label={label} isNone={!value}>
                {value ? link(assuranceLink(view, state), count(value), `${count(value)} ${label.toLowerCase()}: see them`, 'ws-line-link') : value ?? 'Unknown'}
              </Line>
            ))}
          </ul>
          {history ? <SmallChart name={`Earlier results recalled and restored ${history.within}`} series={REVIEWED} history={history} valuesOf={at => history.trends.assurance[at] ?? null} /> : <NoTrend />}
          <p className="ws-row-meta">
            {atLeast ? `Of ${things(figures.repositories, 'repository', 'repositories')} alone: the answer has no room for the others. ` : ''}
            {asked[0] && asked.length === posture.assurance.length ? <>Last reassessed <When at={asked[0]} /> or later.</> : never}{unasked ? ` ${count(unasked)} pending reassessment.` : ''}
          </p>
        </>
      ) : <p className="ws-text ws-muted">{posture.assurance.every(one => one.asked) ? 'No check has a result yet.' : 'Checks were made, and their results are being recorded.'}</p>}
      <NotNarrowed by={kindsText(view)} />
    </Panel>
  );
}

/* ---- Whether monitoring works ------------------------------------------------------------------------------------------ */

const ENDED: readonly Series<'succeeded' | 'failed' | 'stopped'>[] = [
  { key: 'succeeded', label: 'Succeeded', side: 'up', fill: 'appeared' }, { key: 'failed', label: 'Failed', side: 'down', fill: 'appeared', texture: 'striped' }, { key: 'stopped', label: 'Stopped', side: 'down', fill: 'ended' }
];
const SHOWN_REASONS = 3;
/* Half of them took no longer than the one end of the bar, and 95 of 100 no longer than the other. */
function Took({ label, half, most, of }: { readonly label: string; readonly half: number | null; readonly most: number | null; readonly of: number }): ReactElement {
  if (half === null || most === null) return <li className="ws-line"><span className="ws-line-label">{label}</span><span className="ws-muted">No scan finished</span></li>;
  return (
    <li className="ws-line ws-took">
      <span className="ws-line-label">{label}</span><Range half={half} most={most} of={of} />
      <span className="ws-took-said"><span>Median <b>{secondsText(half)}</b></span><span>p95 <b>{secondsText(most)}</b></span></span>
    </li>
  );
}
export function MonitoringPanel({ posture, view, rows, history, link }: PanelProps): ReactElement {
  const figures = followedFigures(posture, rows);
  const { scans, followed } = posture;
  const trends = history?.trends;
  const learned = trends?.learned ?? null;
  const times = trends?.scanTimes ?? null;
  const longest = Math.max(1, times?.waitP95 ?? 0, times?.runP95 ?? 0);
  /* The repositories of one account are not what the whole workspace's are out of. */
  const monitored = view.account === null ? `${figures.active} of ${figures.of}` : figures.active;
  const others = [figures.paused ? `${figures.paused} paused` : '', figures.lost ? `${figures.lost} ended` : ''].filter(Boolean).join(', ');
  const reasons = trends?.scanReasons ?? [];
  const now = [scans.running ? `${scans.running} running` : '', scans.queued ? `${scans.queued} queued` : ''].filter(Boolean).join(', ');
  return (
    <Panel id="wsMonitoringTitle" title="Continuous monitoring" className="ws-tall" metrics={['Monitored repositories', 'Scan time']} about={<><p>{followedSentence(posture, figures, formatInstant)}</p><p>Reconciled: moves of a branch that a check found and no push had told of.</p></>}
      end={link(`/workspace/security/code/scans${view.assetId ? `?repo=${view.assetId}` : ''}`, 'Scan history')}>
      <dl className="ws-stats">
        <Stat label="Monitored" detail={posture.looks ? others || undefined : `Turned on for ${figures.active}`}>{posture.looks ? monitored : 'None now'}</Stat>
        {/* It is told of those that are active alone. */}
        {figures.active ? <Stat label="Last observed" detail={figures.failing ? `${figures.failing} failed the last check` : undefined}>{followed.lookedAt ? `${agoText(followed.lookedAt, posture.asOf)} ago` : 'Not all yet'}</Stat> : null}
        <Stat label="Reconciled" detail={learned && history ? [`of ${count(learned.pushes + learned.found)} moves`, sinceText(history, learned.keptFrom)].filter(Boolean).join(' ') : undefined}>{learned ? count(learned.found) : 'Unknown'}</Stat>
        <Stat label="Now">{now || 'Idle'}</Stat>
      </dl>
      {/* That nothing is monitored is not left to be read from a figure. */}
      {posture.looks && figures.active ? null : <p className="ws-text">{followedSentence(posture, figures, formatInstant)}</p>}
      {history ? (
        <SmallChart name={`Scans that ended ${history.within}`} series={ENDED} history={history}
          valuesOf={at => { const one = history.trends.scans[at]; return one ? { succeeded: one.succeeded, failed: one.failed, stopped: one.cancelled + one.fenced } : null; }} />
      ) : <NoTrend />}
      {times ? <ul className="ws-lines"><Took label="Queued" half={times.waitP50} most={times.waitP95} of={longest} /><Took label="Running" half={times.runP50} most={times.runP95} of={longest} /></ul> : null}
      {times?.count ? <p className="ws-row-meta">Times of {things(times.count, 'scan', 'scans')} with a result.</p> : null}
      {reasons.length ? (
        <ul className="ws-lines ws-reasons" aria-label="Why scans ended without a result">
          {reasons.slice(0, SHOWN_REASONS).map(one => <Line key={`${one.state} ${one.stage ?? ''} ${one.reason}`} mark={null} label={reasonText(one.reason)}>{count(one.count)}</Line>)}
        </ul>
      ) : null}
      <NotNarrowed by={view.account ? 'account' : null} what="Monitored, last observed and now are of the whole workspace: they" />
      <NotNarrowed by={kindsText(view)} />
    </Panel>
  );
}
