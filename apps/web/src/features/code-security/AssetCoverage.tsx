/*
 * Where each selected repository stands, drawn the same on Findings, Reports and Code review (NX-6, NX-9): the per-asset
 * assessment of the findings answer (standing-model.ts), as a bar of the repositories by where their latest scan left
 * them and a row for each one -- its latest scan, why its result may not be current, how much of it was read, and what is
 * open there. What the states mean is workspace-overview.ts's and standing-model.ts's; this draws them.
 *
 * A repository read in part, whose last scan did not finish or that was never scanned is named, never folded into a
 * clean total. How far packages were checked against advisories is said wherever coverage is.
 */
import { useId } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { Parts } from '../../components/charts/marks.tsx';
import type { Part } from '../../components/charts/marks.tsx';
import { About } from '../../components/controls.tsx';
import type { Look } from '../assets/assets-model.ts';
import { Meter, StatusMark, WhenShort, formatInstant } from '../assets/AssetPages.tsx';
import type { PageLinkOf } from '../assets/AssetPages.tsx';
import { COVERAGE_PARTS, advisoryCounts, advisorySentence, coveragePart, coverageSplit, repositoryRows } from '../overview/workspace-overview.ts';
import type { CoveragePart, RepositoryRow } from '../overview/workspace-overview.ts';
import { filtersSearch } from './findings-address.ts';
import { SEVERITIES, lapseOf, limitShort, meterOf, scanSentence, severityLabel } from './scan-model.ts';
import { SeverityMark } from './Severity.tsx';
import { NO_FILTERS, assetCoverageWord, assetStatusLook, isCounted, staleShort } from './standing-model.ts';
import type { Filters, Standing } from './standing-model.ts';

/* A repository's full name, breaking between owner and name first, inside a part only when it alone is wider than the line. */
export function RepoName({ name }: { readonly name: string }): ReactElement {
  const at = name.indexOf('/');
  if (at < 0) return <span className="ws-mono ws-repo">{name}</span>;
  return <span className="ws-mono ws-repo"><span className="ws-repo-part">{name.slice(0, at + 1)}</span><span className="ws-repo-part">{name.slice(at + 1)}</span></span>;
}

const PART_WORDS: Readonly<Record<CoveragePart, string>> = Object.freeze({
  complete: 'Read in full', partial: 'Partial', unsuccessful: 'Last scan did not finish', running: 'Queued or scanning', never: 'Never scanned'
});
export const PART_LOOKS: Readonly<Record<CoveragePart, Look>> = Object.freeze({
  complete: { tone: 'good', glyph: 'check' }, partial: { tone: 'serious', glyph: 'alert' }, unsuccessful: { tone: 'critical', glyph: 'cross' },
  running: { tone: 'info', glyph: 'dot' }, never: { tone: 'pending', glyph: 'ring' }
});
export const partWord = (part: CoveragePart): string => PART_WORDS[part];
/* Drawn in ink and by texture: a repository that was read is no good news about what is in it, and has no colour that says so. */
const PART_DRAWN: Readonly<Record<CoveragePart, Pick<Part, 'fill' | 'texture'>>> = Object.freeze({
  complete: { fill: 'ink' }, partial: { fill: 'ink', texture: 'striped' }, unsuccessful: { fill: 'ended' }, running: { fill: 'ended', texture: 'striped' }, never: { fill: 'ink', texture: 'outline' }
});
export const CoverageBar = ({ counts }: { readonly counts: Readonly<Record<CoveragePart, number>> }): ReactElement =>
  <Parts parts={COVERAGE_PARTS.map(key => ({ key, count: counts[key], ...PART_DRAWN[key] }))} />;

/*
 * The selected repositories by where their latest scan left them: a bar to see the shares, and the legend that says
 * them, the bar's whole text equivalent. Every part is in the legend, one with none receding.
 */
export function CoverageSplit({ rows }: { readonly rows: readonly RepositoryRow[] }): ReactElement | null {
  const caption = useId();
  if (!rows.length) return null;
  const split = coverageSplit(rows);
  return (
    <div className="ws-split-block">
      <p className="ws-caption" id={caption}>{rows.length} selected {rows.length === 1 ? 'repository' : 'repositories'}, by where the latest scan left {rows.length === 1 ? 'it' : 'them'}</p>
      <CoverageBar counts={split} />
      <ul className="ws-cover-legend" aria-labelledby={caption}>
        {COVERAGE_PARTS.map(part => (
          <li key={part} data-zero={split[part] === 0 ? 'true' : undefined}>
            <StatusMark look={PART_LOOKS[part]}><b>{split[part]}</b> {PART_WORDS[part].toLowerCase()}</StatusMark>
          </li>
        ))}
      </ul>
    </div>
  );
}

/* ---- The cells of a repository's row ---------------------------------------------------------------------------- */

/* What a figure of a row says where nobody can say it. */
export const NotKnown = ({ why = 'not known' }: { readonly why?: string }): ReactElement => <span className="ws-muted">–<span className="ws-sr"> {why}</span></span>;
/* The findings of one repository that a count is of. */
export const findingsOf = (assetId: string, narrowed: Partial<Filters> = {}): string => `/workspace/findings${filtersSearch({ ...NO_FILTERS, assetId, ...narrowed }, null)}`;

/* Where the latest scan left it and when, and in a few words why the result shown may not be current. */
export function ScanCell({ row: { latest, status, stale } }: { readonly row: RepositoryRow }): ReactElement {
  return (
    <span className="ws-cell-stack">
      <span className="ws-cell-row">
        <StatusMark look={assetStatusLook(status)}>{assetCoverageWord(status)}</StatusMark>
        {latest ? <span className="ws-row-meta"><WhenShort at={latest.requestedAt} />{latest.attempts > 1 ? `, attempt ${latest.attempts} of ${latest.maxAttempts}` : ''}</span> : null}
      </span>
      {latest && lapseOf(latest) ? <span className="ws-row-meta">{scanSentence(latest, formatInstant)}</span> : null}
      {stale.length ? <span className="ws-row-meta">{staleShort(stale)}</span> : null}
    </span>
  );
}
/* How much the result that is counted read, with what limited it, and of when it is where a later scan gave none. */
export function ReadCell({ row: { result, latest } }: { readonly row: RepositoryRow }): ReactElement {
  if (!result) return <span className="ws-muted">No result yet</span>;
  const { read, eligible, limits } = result.coverage;
  const [some, all] = [read.toLocaleString(), eligible.toLocaleString()];
  return (
    <span className="ws-cell-stack">
      <span className="ws-read"><Meter ratio={meterOf(read, eligible)} /><span aria-hidden="true">{some}/{all}</span><span className="ws-sr">{some} of {all} eligible {eligible === 1 ? 'file' : 'files'}</span></span>
      {limits.length ? <span className="ws-row-meta">{limits.map(limitShort).join(', ')}</span> : null}
      {result.finishedAt && latest?.scanId !== result.scanId ? <span className="ws-row-meta">Result of <WhenShort at={result.finishedAt} /></span> : null}
    </span>
  );
}
/* What is open at that result, by severity; each count leads to what it counts. */
export function OpenCell({ row: { open, assetId, fullName }, link }: { readonly row: RepositoryRow; readonly link: PageLinkOf }): ReactElement {
  if (!open) return <NotKnown />;
  const cells = SEVERITIES.map((severity): readonly [string, ReactNode] => {
    const word = severityLabel(severity).toLowerCase();
    const mark = <SeverityMark severity={severity} zero={!open[severity]}>{open[severity]}<span className="ws-sr"> {word}</span></SeverityMark>;
    return [severity, open[severity] ? link(findingsOf(assetId, { severity }), mark, `${open[severity]} open, ${word} in ${fullName}: see them`, 'ws-cell-link') : mark];
  });
  return <span className="ws-open-cell">{cells.map(([key, cell]) => <span key={key}>{cell}</span>)}</span>;
}

/*
 * A table that has its columns where there is room for them, and is a list of short items where there is not: the same
 * cells laid out anew, so it keeps its roles by name. `heads` are its columns; one of no words is read out all the same.
 */
export interface Head { readonly label: string; readonly isCount?: boolean; readonly isRead?: boolean }
export function DenseTable({ caption, heads, className = '', children }: { readonly caption: string; readonly heads: readonly Head[]; readonly className?: string; readonly children: ReactNode }): ReactElement {
  return (
    <div className="ws-room">
      <table className={`ws-table ws-dense ${className}`.trim()} role="table">
        <caption className="ws-sr">{caption}</caption>
        <thead role="rowgroup">
          <tr role="row">
            {heads.map(({ label, isCount, isRead }) => <th key={label} scope="col" role="columnheader" className={isCount ? 'ws-num' : undefined}>{isRead ? <span className="ws-sr">{label}</span> : label}</th>)}
          </tr>
        </thead>
        {children}
      </table>
    </div>
  );
}
/* One cell of it. `name` stands before it as an item, where no head does. */
export const Cell = ({ name, isCount = false, isWide = false, children }: { readonly name?: string; readonly isCount?: boolean; readonly isWide?: boolean; readonly children: ReactNode }): ReactElement =>
  <td role="cell" className={isCount ? 'ws-num' : undefined} data-name={name} data-wide={isWide ? '' : undefined}>{children}</td>;

const DEPENDENCIES_PAGE = '/workspace/security/code/dependencies';
const HEADS: readonly Head[] = Object.freeze([{ label: 'Repository' }, { label: 'Latest scan' }, { label: 'Coverage' }, { label: 'Open' }]);

/* Each selected repository's coverage, as a card: the bar, then a row for each, then what is not counted and how far advisories were checked. */
export function AssetCoverage({ standing, link, title = 'Coverage by repository', headingId }: {
  readonly standing: Standing; readonly link: PageLinkOf; readonly title?: string; readonly headingId: string;
}): ReactElement {
  const rows = repositoryRows(standing, new Date());
  const notCounted = standing.assets.filter(asset => !isCounted(asset));
  return (
    <section className="ws-card" aria-labelledby={headingId}>
      <div className="ws-card-head">
        <span className="ws-card-name">
          <h2 className="ws-card-title" id={headingId}>{title}</h2>
          <About of={title}>
            <p>Each repository counts at its latest scan that finished with a result. A newer scan that failed or was stopped does not replace it.</p>
            <p>A finding that a scan of a part of the commit did not see is counted as not seen, not as fixed.</p>
          </About>
        </span>
        {link('/workspace/security/code/scans', 'Scan history')}
      </div>
      {rows.length ? (
        <>
          <CoverageSplit rows={rows} />
          <DenseTable caption="Each selected repository: where its latest scan left it, how much the result its findings are counted from read, and what is open there" heads={HEADS}>
            <tbody role="rowgroup">
              {rows.map(row => (
                <tr key={row.assetId} role="row" data-part={coveragePart(row)}>
                  <th scope="row" role="rowheader"><RepoName name={row.fullName} /></th>
                  <Cell isWide><ScanCell row={row} /></Cell>
                  <Cell><ReadCell row={row} /></Cell>
                  <Cell><OpenCell row={row} link={link} /></Cell>
                </tr>
              ))}
            </tbody>
          </DenseTable>
        </>
      ) : <p className="ws-text ws-muted">No repository is selected, so none is assessed. That is not a clean result.</p>}
      {notCounted.length ? (
        <p className="ws-text ws-muted">
          Not counted, no longer selected or listed: {notCounted.map(one => one.fullName).join(', ')}. Their earlier results are kept, not counted.
        </p>
      ) : null}
      {standing.assetsTruncated ? <p className="ws-text ws-muted">Only the first 1,000 repositories by name were assessed.</p> : null}
      <p className="ws-row-meta">
        {advisorySentence(advisoryCounts(rows))} {link(DEPENDENCIES_PAGE, 'Dependencies')}
      </p>
    </section>
  );
}
