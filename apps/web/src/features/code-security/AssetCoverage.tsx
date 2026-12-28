/*
 * Where each selected repository stands, drawn the same on the Overview, Findings and Reports (NX-6): the per-asset
 * assessment of the findings answer (standing-model.ts), as a bar of the repositories by where their latest scan left
 * them and a list of each one -- its latest scan, the result its findings are counted from and how much of it was
 * read, why that result may not be current, and what is open there. What the states mean is workspace-overview.ts's
 * and standing-model.ts's; this draws them.
 *
 * A repository read in part, whose last scan did not finish or that was never scanned is named, never folded into a
 * clean total. Packages are not checked against advisories by any scan yet, and that is said wherever coverage is.
 */
import { useId } from 'react';
import type { ReactElement } from 'react';

import { Parts } from '../../components/charts/marks.tsx';
import type { Part } from '../../components/charts/marks.tsx';
import type { Look } from '../assets/assets-model.ts';
import { Meter, StatusMark, When, formatInstant } from '../assets/AssetPages.tsx';
import type { PageLinkOf } from '../assets/AssetPages.tsx';
import { COVERAGE_PARTS, advisoryCounts, advisorySentence, coveragePart, coverageSplit, repositoryRows } from '../overview/workspace-overview.ts';
import type { CoveragePart, RepositoryRow } from '../overview/workspace-overview.ts';
import { lapseOf, meterOf, scanSentence } from './scan-model.ts';
import { assetCoverageWord, assetStatusLook, isCounted, staleLabel } from './standing-model.ts';
import type { Standing } from './standing-model.ts';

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

/* What a result read, from its own numbers: "1,200 of 1,904 eligible files". */
function ReadText({ row }: { readonly row: RepositoryRow }): ReactElement {
  if (!row.result) return <span className="ws-muted">No result yet</span>;
  const { read, eligible } = row.result.coverage;
  return (
    <span className="ws-cell-stack">
      <span>{read.toLocaleString()} of {eligible.toLocaleString()} eligible {eligible === 1 ? 'file' : 'files'}<Meter ratio={meterOf(read, eligible)} /></span>
      <span className="ws-row-meta">{row.result.finishedAt ? <>Result of <When at={row.result.finishedAt} /></> : 'Result'}</span>
    </span>
  );
}

/* Why the result shown may not be current, in one line; nothing when it is. */
function StaleLine({ row }: { readonly row: RepositoryRow }): ReactElement | null {
  if (!row.stale.length) return null;
  return <span className="ws-row-meta ws-stale">Not current: {row.stale.map(staleLabel).join('; ')}.</span>;
}

function LatestScan({ row }: { readonly row: RepositoryRow }): ReactElement {
  return (
    <span className="ws-cell-stack">
      <StatusMark look={assetStatusLook(row.status)}>{assetCoverageWord(row.status)}</StatusMark>
      {row.latest ? <span className="ws-row-meta">Latest scan <When at={row.latest.requestedAt} /></span> : null}
      {row.latest && lapseOf(row.latest) ? <span className="ws-row-meta">{scanSentence(row.latest, formatInstant)}</span> : null}
      <StaleLine row={row} />
    </span>
  );
}

const DEPENDENCIES_PAGE = '/workspace/security/code/dependencies';

/*
 * Each selected repository's coverage, as a card: the bar, then a table on a wide screen and the same as short cards on
 * a narrow one, then what is not counted and the advisories that are not checked.
 */
export function AssetCoverage({ standing, link, title = 'Coverage by repository', headingId }: {
  readonly standing: Standing; readonly link: PageLinkOf; readonly title?: string; readonly headingId: string;
}): ReactElement {
  const rows = repositoryRows(standing, new Date());
  const notCounted = standing.assets.filter(asset => !isCounted(asset));
  return (
    <section className="ws-card ws-coverage" aria-labelledby={headingId}>
      <div className="ws-card-head">
        <h2 className="ws-card-title" id={headingId}>{title}</h2>
        {link('/workspace/security/code/scans', 'Scan history')}
      </div>
      {rows.length ? (
        <>
          <CoverageSplit rows={rows} />
          <table className="ws-table ws-only-wide">
            <caption className="ws-sr">Each selected repository: where its latest scan left it, the result its findings are counted from, and what is open there</caption>
            <thead>
              <tr><th scope="col">Repository</th><th scope="col">Latest scan</th><th scope="col">Counted result</th><th scope="col" className="ws-num">Open</th></tr>
            </thead>
            <tbody>
              {rows.map(row => (
                <tr key={row.assetId} data-part={coveragePart(row)}>
                  <th scope="row"><RepoName name={row.fullName} /></th>
                  <td><LatestScan row={row} /></td>
                  <td><ReadText row={row} /></td>
                  <td className="ws-num">{row.open ? <b>{row.openTotal}</b> : <span className="ws-muted">Not counted</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <ul className="ws-cards ws-only-narrow" aria-label={title}>
            {rows.map(row => (
              <li key={row.assetId} className="ws-mini" data-part={coveragePart(row)}>
                <p className="ws-row-title"><RepoName name={row.fullName} /></p>
                <LatestScan row={row} />
                <p className="ws-row-meta"><ReadText row={row} /></p>
                <p className="ws-row-meta">{row.open ? `${row.openTotal} open` : 'No result, so nothing is counted.'}</p>
              </li>
            ))}
          </ul>
        </>
      ) : <p className="ws-text ws-muted">No repository is selected, so none is assessed. That is not a clean result.</p>}
      {notCounted.length ? (
        <p className="ws-text ws-muted">
          Not counted, no longer selected or listed: {notCounted.map(one => one.fullName).join(', ')}. Their earlier results are kept, not counted.
        </p>
      ) : null}
      {standing.assetsTruncated ? <p className="ws-text ws-muted">Only the first 1,000 repositories by name were assessed.</p> : null}
      <p className="ws-text ws-muted">
        Each repository counts at its latest scan that finished with a result; a newer scan that failed or was stopped does not replace it. A finding a
        scan that read only part of the commit did not see is counted as not seen, not as fixed.
      </p>
      <p className="ws-text ws-muted">
        {advisorySentence(advisoryCounts(rows))} {link(DEPENDENCIES_PAGE, 'Dependencies')}
      </p>
    </section>
  );
}
