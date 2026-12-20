/*
 * Code Security -> Scan history (NX-6): every scan of the selected repositories, newest first, across all of them --
 * its state, the commit it read, when it was asked for, how long it took and what it found. Each opens in Code
 * review. A table on a wide screen; on a narrow one the same scans as a list, each a few short lines.
 *
 * A scan that failed or was stopped has no result, and says so; its finding count is not shown as a nought.
 */
import { useEffect, useState } from 'react';
import type { ReactElement } from 'react';

import { ASSETS_PAGE, selectedRepositories } from '../assets/assets-model.ts';
import { Failed, Reading, StatusMark, When, loaded, useOverview, useSend } from '../assets/AssetPages.tsx';
import type { PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import { elapsedText, readScans, scanLook, scansPath, shortCommit, stateLabel } from './scan-model.ts';
import type { Scan } from './scan-model.ts';
import { OVERVIEW_REPOSITORIES } from '../overview/workspace-overview.ts';
import { RepoName } from '../overview/WorkspaceOverview.tsx';

const STATES_WITHOUT_RESULT = new Set(['failed', 'cancelled', 'fenced']);
const findingsText = (scan: Scan): string => {
  if (scan.findingCount === null) return STATES_WITHOUT_RESULT.has(scan.state) ? 'No result' : '—';
  return `${scan.findingCount} ${scan.findingCount === 1 ? 'finding' : 'findings'}`;
};
export const scanAddress = (scan: Scan): string => `/workspace/security/code?asset=${encodeURIComponent(scan.assetId)}&scan=${encodeURIComponent(scan.scanId)}`;

export function ScanHistoryPage({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const { standing: overview, reload } = useOverview(send);
  const [scans, setScans] = useState<{ readonly list: readonly Scan[]; readonly failed: number } | null>(null);
  const ids = overview.kind === 'ready' ? selectedRepositories(overview.value).slice(0, OVERVIEW_REPOSITORIES).map(one => one.assetId).join(' ') : null;
  useEffect(() => {
    if (ids === null) return undefined;
    let live = true;
    void (async () => {
      const read = await Promise.all((ids ? ids.split(' ') : []).map(async id => loaded(await send('GET', scansPath(id)), readScans, '')));
      if (!live) return;
      const list = read.flatMap(one => (one.kind === 'ready' ? one.value : [])).sort((a, b) => Date.parse(b.requestedAt) - Date.parse(a.requestedAt));
      setScans({ list, failed: read.filter(one => one.kind !== 'ready').length });
    })();
    return () => { live = false; };
  }, [send, ids]);

  if (overview.kind === 'loading') return <Reading what="Reading the selected repositories…" />;
  if (overview.kind === 'failed') return <Failed said={overview.said} retry={reload} />;
  if (ids === '') {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsHistoryEmpty">
        <h2 className="ws-card-title" id="wsHistoryEmpty">No repository selected</h2>
        <p className="ws-text">Scans are kept for the repositories selected in Assets, and none is selected. Nothing has been scanned.</p>
        <div className="ws-actions">{link(ASSETS_PAGE, 'Select repositories in Assets')}</div>
      </section>
    );
  }
  if (!scans) return <Reading what="Reading the scans of the selected repositories…" />;
  return (
    <section className="ws-card" aria-labelledby="wsHistoryTitle">
      <div className="ws-card-head">
        <h2 className="ws-card-title" id="wsHistoryTitle">Scans, newest first</h2>
        <p className="ws-card-meta">{scans.list.length} {scans.list.length === 1 ? 'scan' : 'scans'}</p>
      </div>
      {scans.failed ? <p className="ws-text ws-muted">The scans of {scans.failed} {scans.failed === 1 ? 'repository' : 'repositories'} could not be read, so they are not listed.</p> : null}
      {scans.list.length === 0 ? <p className="ws-text ws-muted">No scan has been requested for the selected repositories.</p> : (
        <>
          <table className="ws-table ws-only-wide">
            <caption className="ws-sr">Every scan of the selected repositories, newest first</caption>
            <thead><tr><th scope="col">Repository</th><th scope="col">State</th><th scope="col">Commit</th><th scope="col">Requested</th><th scope="col">Took</th><th scope="col" className="ws-num">Result</th><th scope="col"><span className="ws-sr">Open</span></th></tr></thead>
            <tbody>
              {scans.list.map(scan => (
                <tr key={scan.scanId}>
                  <th scope="row"><RepoName name={scan.fullName} /></th>
                  <td><StatusMark look={scanLook(scan.state)}>{stateLabel(scan.state)}</StatusMark></td>
                  <td>{scan.commit ? <span className="ws-mono ws-id">{shortCommit(scan.commit)}</span> : 'Not fixed yet'}</td>
                  <td><When at={scan.requestedAt} /></td>
                  <td>{elapsedText(scan.requestedAt, scan.finishedAt) ?? '—'}</td>
                  <td className="ws-num">{findingsText(scan)}</td>
                  <td className="ws-cell-end">{link(scanAddress(scan), 'Open', `Open, the scan of ${scan.fullName} requested ${new Date(scan.requestedAt).toLocaleString()}`)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <ul className="ws-cards ws-only-narrow" aria-label="Every scan of the selected repositories, newest first">
            {scans.list.map(scan => (
              <li key={scan.scanId} className="ws-mini">
                <p className="ws-row-title"><RepoName name={scan.fullName} /></p>
                <p className="ws-row-meta"><StatusMark look={scanLook(scan.state)}>{stateLabel(scan.state)}</StatusMark> · {findingsText(scan)}</p>
                <p className="ws-row-meta">{scan.commit ? <span className="ws-mono">{shortCommit(scan.commit)}</span> : 'No commit yet'} · <When at={scan.requestedAt} /></p>
                {link(scanAddress(scan), 'Open this scan', `Open this scan, of ${scan.fullName} requested ${new Date(scan.requestedAt).toLocaleString()}`)}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
