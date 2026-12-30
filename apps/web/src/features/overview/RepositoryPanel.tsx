/*
 * Each repository of the first page's view (NX-9), the gravest first or by any of its columns: what is open there, how
 * much of it was read and when, what advisories name, which earlier results ask for something, and whether it is
 * monitored. Each count leads to what it counts. Eight are shown, and then all of them.
 */
import { useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { StatusMark, When } from '../assets/AssetPages.tsx';
import type { PageLinkOf } from '../assets/AssetPages.tsx';
import { RepoName, partWord } from '../code-security/AssetCoverage.tsx';
import { SeverityMark } from '../code-security/FindingsPage.tsx';
import { comparedNote, isTold } from '../code-security/known-model.ts';
import type { KnownCount } from '../code-security/known-model.ts';
import { SEVERITIES, severityLabel } from '../code-security/scan-model.ts';
import type { Severity } from '../code-security/scan-model.ts';
import { assetCoverageWord, assetStatusLook, staleLine } from '../code-security/standing-model.ts';
import type { Watch, WatchState } from '../code-security/watch-model.ts';
import { NotNarrowed, Panel } from './Panel.tsx';
import type { PanelProps } from './Panel.tsx';
import { agoText } from './overview-figures.ts';
import { isBySeverity, openLink } from './overview-view.ts';
import type { OverviewView } from './overview-view.ts';
import { assuranceLink, dependenciesLink, reviewLink, scanLink } from './posture-model.ts';
import type { PostureRow, Relied } from './posture-model.ts';
import { coveragePart } from './workspace-overview.ts';
import type { CoveragePart } from './workspace-overview.ts';

const FIRST = 8;
const PERCENT = 100;
type Column = Severity | 'name' | 'overdue' | 'coverage' | 'fresh' | 'advisories' | 'assurance';
/* What is known now of a repository's earlier results: nothing where all of them are still to be asked about again, or there are none. */
const reliedOn = ({ relied }: Pick<PostureRow, 'relied'>): Relied | null => (relied && relied.holds + relied.failed + relied.again + relied.unknown ? relied : null);
/* What a column is ordered by; null where it is not known, which comes last whichever way it goes. */
const VALUES: Readonly<Record<Column, (row: PostureRow) => number | string | null>> = Object.freeze({
  name: ({ fullName }) => fullName, critical: ({ open }) => open?.critical ?? null, serious: ({ open }) => open?.serious ?? null, warning: ({ open }) => open?.warning ?? null,
  overdue: ({ open, overdue }) => (open ? overdue : null), coverage: ({ result }) => (result?.coverage.eligible ? result.coverage.read / result.coverage.eligible : null),
  fresh: ({ result }) => result?.finishedAt ?? null, advisories: row => namedOf(row)?.affected ?? null, assurance: row => { const relied = reliedOn(row); return relied && relied.again + relied.failed; }
});
interface Order { readonly by: Column; readonly isUp: boolean }
function ordered(rows: readonly PostureRow[], order: Order | null): readonly PostureRow[] {
  if (!order) return rows;
  const [valueOf, way] = [VALUES[order.by], order.isUp ? 1 : -1];
  return [...rows].sort((a, b) => {
    const [one, other] = [valueOf(a), valueOf(b)];
    if (one === null || other === null) return Number(one === null) - Number(other === null);
    return way * (typeof one === 'number' && typeof other === 'number' ? one - other : String(one).localeCompare(String(other)));
  });
}

const WATCH_WORDS: Readonly<Record<WatchState, string>> = Object.freeze({ active: 'On', paused: 'Paused', ended: 'Ended' });
interface RowProps { readonly row: PostureRow; readonly view: OverviewView; readonly asOf: string; readonly link: PageLinkOf; readonly watches: ReadonlyMap<string, Watch> | null }

/* How much of it the shown result read, and why that is not the whole of it or not of now; it leads to the scan. */
function Coverage({ row, link }: Pick<RowProps, 'row' | 'link'>): ReactElement {
  const { result, stale, status } = row;
  const share = result?.coverage.eligible ? Math.floor((PERCENT * result.coverage.read) / result.coverage.eligible) : null;
  const word = <StatusMark look={assetStatusLook(status)}>{assetCoverageWord(status)}</StatusMark>;
  return (
    <span className="ws-cover-cell" title={stale.length ? staleLine(stale, 'Counted from an earlier result') : undefined}>
      {result && !row.complete ? link(scanLink(row.assetId, result.scanId), word, `${assetCoverageWord(status)}, ${row.fullName}: see its scan`, 'ws-cell-link') : word}
      {share === null || row.complete ? null : <span className="ws-row-meta">{share}%</span>}
      {stale.length ? <span className="ws-sr">. {staleLine(stale, 'Counted from an earlier result')}</span> : null}
    </span>
  );
}
function Fresh({ row, asOf }: Pick<RowProps, 'row' | 'asOf'>): ReactElement {
  const at = row.result?.finishedAt;
  if (!at) return <span className="ws-muted">No result</span>;
  return <span title={row.stale.length ? 'Not current' : undefined}>{agoText(at, asOf).replace(' ', '\u00a0')}<span className="ws-sr"> ago, <When at={at} /></span>{row.stale.length ? <span className="ws-row-meta"> not current</span> : null}</span>;
}
const nothing = <span className="ws-muted">–<span className="ws-sr"> not known</span></span>;
/* A count that leads to what it counts, told with whose it is. */
const counted = (link: PageLinkOf, value: number, to: string, what: string, fullName: string, shown: ReactNode = value): ReactNode => (value ? link(to, shown, `${value} ${what} in ${fullName}: see them`, 'ws-cell-link') : shown);
/* What advisories name of a repository: null where none does and no package is known to have been compared. */
const namedOf = ({ known }: Pick<PostureRow, 'known'>): KnownCount | null => (known && isTold(known) ? known : null);
/* None named where not every package was compared is less than none; and whatever an earlier scan's list was judged by is said to be by that. */
const shortOf = (known: KnownCount): string | null => (known.affected && known.compared !== 'earlier' ? null : comparedNote(known));
function advisoriesOf({ row, link }: Pick<RowProps, 'row' | 'link'>, of: OverviewView): ReactNode {
  const known = namedOf(row);
  if (!known) return nothing;
  const { affected, possible, all, compared } = known;
  const short = shortOf(known);
  return (
    <>
      {all ? null : <span className="ws-row-meta">at least </span>}{counted(link, affected, dependenciesLink(of), 'advisories', row.fullName)}
      {possible ? <span className="ws-row-meta"> +{possible} may</span> : null}{short ? <span className="ws-row-meta">{possible ? ', ' : ' '}{short}{compared === 'some' ? <span className="ws-sr">: not every package was compared</span> : null}</span> : null}
    </>
  );
}
/* The same in words, on a narrow page: none is said where every package was compared and none may name one, and nothing less is taken for that. */
function advisoriesText(row: Pick<PostureRow, 'known'>): string {
  const known = namedOf(row);
  if (!known) return 'Advisories unknown';
  const { affected, possible, all, compared } = known;
  const some = `${all ? '' : 'at least '}${affected || possible} ${(affected || possible) === 1 ? 'advisory' : 'advisories'}`;
  const more = possible ? `${some}, +${possible} may match` : some;
  if (affected || possible) return [affected ? more : `${some} may match`, shortOf(known)].filter(Boolean).join(', ');
  if (compared === 'empty') return 'No package listed';
  return compared === 'all' ? 'No advisories' : 'Advisories compared in part';
}
/* What is open there and past due; beside it, of how many no day to act is known. */
function overdueOf({ row: { open, overdue, undated, fullName }, link }: Pick<RowProps, 'row' | 'link'>, of: OverviewView): ReactNode {
  if (!open || overdue === null) return nothing;
  return <>{counted(link, overdue, openLink(of, { due: 'overdue' }), 'overdue', fullName)}{undated ? <span className="ws-row-meta">, {undated} undated</span> : null}</>;
}
function assuranceOf({ row, link }: Pick<RowProps, 'row' | 'link'>, of: OverviewView): ReactNode {
  const relied = reliedOn(row);
  if (!relied) return nothing;
  const due = relied.again + relied.failed;
  return (
    <span className={due ? 'ws-cell-pair' : 'ws-cell-pair ws-muted'}>
      {counted(link, relied.again, assuranceLink(of, 'again'), 'results that require requalification', row.fullName)} / {counted(link, relied.failed, assuranceLink(of, 'failed'), 'failed checks', row.fullName)}
      {relied.unasked ? <span className="ws-row-meta">, {relied.unasked} pending</span> : null}
    </span>
  );
}

function Row({ row, view, asOf, link, watches }: RowProps): ReactElement {
  const of = { ...view, assetId: row.assetId, account: null };
  const watch = watches?.get(row.assetId);
  return (
    <tr>
      <th scope="row">{link(reviewLink(of), <RepoName name={row.fullName} />, row.fullName, 'ws-cell-link')}</th>
      {SEVERITIES.map(severity => (
        <td key={severity} className="ws-num">{row.open ? counted(link, row.open[severity], openLink(of, { severity }), `open, ${severityLabel(severity).toLowerCase()}`, row.fullName,
          <SeverityMark severity={severity} zero={!row.open[severity]}>{row.open[severity]}</SeverityMark>) : nothing}</td>
      ))}
      <td className="ws-num">{overdueOf({ row, link }, of)}</td>
      <td><Coverage row={row} link={link} /></td>
      <td className="ws-cell-line"><Fresh row={row} asOf={asOf} /></td>
      <td className="ws-num">{advisoriesOf({ row, link }, of)}</td>
      <td className="ws-num">{assuranceOf({ row, link }, of)}</td>
      {watches ? <td>{watch ? WATCH_WORDS[watch.state] : <span className="ws-muted">Off</span>}</td> : null}
    </tr>
  );
}

function Item({ row, view, asOf, link }: RowProps): ReactElement {
  const of = { ...view, assetId: row.assetId, account: null };
  return (
    <li className="ws-repo-item">
      <span className="ws-repo-name">{link(reviewLink(of), <RepoName name={row.fullName} />, row.fullName, 'ws-cell-link')}</span>
      <span className={row.open ? 'ws-repo-counts' : undefined}>
        {row.open ? SEVERITIES.map(severity => <span key={severity}>{counted(link, row.open?.[severity] ?? 0, openLink(of, { severity }), `open, ${severityLabel(severity).toLowerCase()}`, row.fullName,
          <SeverityMark severity={severity} zero={!row.open?.[severity]}>{row.open?.[severity]}<span className="ws-sr"> {severityLabel(severity).toLowerCase()}</span></SeverityMark>)}</span>) : <span className="ws-muted">No result</span>}
      </span>
      <span className="ws-repo-more"><Coverage row={row} link={link} />{row.result ? <span><Fresh row={row} asOf={asOf} /></span> : null}{row.overdue ? <span>{row.overdue} overdue</span> : null}{row.overdue === null ? <span>Overdue unknown</span> : null}{row.overdue !== null && row.undated ? <span>{row.undated} undated</span> : null}{row.result ? <span>{advisoriesText(row)}</span> : null}</span>
    </li>
  );
}

const HEADS: readonly { readonly by: Column; readonly label: string; readonly isCount?: boolean }[] = [
  { by: 'name', label: 'Repository' }, ...SEVERITIES.map(by => ({ by, label: severityLabel(by), isCount: true })), { by: 'overdue', label: 'Overdue', isCount: true },
  { by: 'coverage', label: 'Coverage' }, { by: 'fresh', label: 'Latest result' }, { by: 'advisories', label: 'Advisories', isCount: true }, { by: 'assurance', label: 'Requalify / failed', isCount: true }
];

export function RepositoryPanel({ posture, view, rows, link, watches, part, onAllParts }: PanelProps & {
  readonly watches: ReadonlyMap<string, Watch> | null;
  /* What of the coverage the table is narrowed to, by the panel above it. */
  readonly part: CoveragePart | null; readonly onAllParts: () => void;
}): ReactElement {
  const [order, setOrder] = useState<Order | null>(null);
  const [isAll, setIsAll] = useState(false);
  const all = ordered(part ? rows.filter(one => coveragePart(one) === part) : rows, order);
  const shown = isAll ? all : all.slice(0, FIRST);
  /* There is a column for each severity, so each is counted and leads to its own, whatever the page is of. */
  const more = { view: { ...view, severities: [] }, asOf: posture.asOf, link, watches };
  /* Words from A, and figures from the most, are what somebody who presses a head wants first. */
  const sort = (by: Column): void => setOrder(now => ({ by, isUp: now?.by === by ? !now.isUp : by === 'name' }));
  const direction = (by: Column): 'ascending' | 'descending' | undefined => { if (order?.by !== by) return undefined; return order.isUp ? 'ascending' : 'descending'; };
  return (
    <Panel id="wsReposTitle" title="Repositories" end={(
      <span className="ws-head-end">
        {part ? <button type="button" className="ws-reset" onClick={onAllParts}>{partWord(part)} only. Show all {rows.length}</button> : null}
        {link('/workspace/assets', 'All assets')}
      </span>
    )}>
      <table className="ws-table ws-repos">
        <caption className="ws-sr">Each selected repository: what is open at its latest result, how much of it was read and when, what advisories name, its earlier results and whether it is monitored</caption>
        <thead>
          <tr>
            {HEADS.map(({ by, label, isCount }) => (
              <th key={by} scope="col" className={isCount ? 'ws-num' : undefined} aria-sort={direction(by)}><button type="button" className="ws-sort" onClick={() => sort(by)}>{label}<span className="ws-sort-mark" aria-hidden="true" /></button></th>
            ))}
            {watches ? <th scope="col">Monitored</th> : null}
          </tr>
        </thead>
        <tbody>{shown.map(row => <Row key={row.assetId} row={row} {...more} />)}</tbody>
      </table>
      <ul className="ws-repo-items" aria-label="Repositories">{shown.map(row => <Item key={row.assetId} row={row} {...more} />)}</ul>
      {all.length > FIRST ? <button type="button" className="ws-reset ws-more" aria-expanded={isAll} onClick={() => setIsAll(now => !now)}>{isAll ? `Show the first ${FIRST}` : `Show all ${all.length}`}</button> : null}
      {posture.assetsTruncated ? <p className="ws-row-meta">Only the first 1,000 repositories are told of here.</p> : null}
      <NotNarrowed by={isBySeverity(view) ? 'severity' : null} />
    </Panel>
  );
}
