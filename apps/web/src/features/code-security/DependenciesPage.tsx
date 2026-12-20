/*
 * Code Security -> Dependencies (NX-6), as it honestly stands: no scan looks the packages it lists up in an advisory
 * database yet, so no known vulnerability in a dependency is reported anywhere in the workspace. The page says so first,
 * then what the scans did read of each repository's manifests, lockfiles and pipelines (the scanner's own class counts
 * of its latest result), then the supply-chain findings Uranus makes from those files. No inventory, advisory or
 * score is shown that the service does not have.
 *
 * The class counts come from each counted repository's latest result: one scan read each, at most
 * DEPENDENCY_REPOSITORIES of them.
 */
import { useEffect, useState } from 'react';
import type { ReactElement } from 'react';

import { Callout, Reading, loaded, useSend } from '../assets/AssetPages.tsx';
import type { PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import { repositoryRows } from '../overview/workspace-overview.ts';
import type { RepositoryRow } from '../overview/workspace-overview.ts';
import { RepoName } from './AssetCoverage.tsx';
import { FindingsPage } from './FindingsPage.tsx';
import type { FindingsScope } from './FindingsPage.tsx';
import { readScanDetail, scanPath } from './scan-model.ts';
import type { CoverageClass } from './scan-model.ts';
import { findingsPath, readStanding } from './standing-model.ts';

export const DEPENDENCY_REPOSITORIES = 12;
/* The scanner's classes that hold what a dependency check would read (scan-model.ts classLabel). */
const MANIFESTS = 'manifests';
const LOCKS = 'locks_and_pipelines';

interface Read { readonly row: RepositoryRow; readonly classes: readonly CoverageClass[] | null | 'unread' }

function classCell(read: Read, name: string): ReactElement | string {
  if (!read.row.result) return 'No result yet';
  if (read.classes === 'unread') return 'Could not be read';
  const one = read.classes?.find(entry => entry.name === name);
  if (!read.classes || !one) return 'Not counted by that scan';
  return <>{one.released} of {one.inTree} read</>;
}

function useWhatWasRead(deps: PageDeps): readonly Read[] | null | 'failed' {
  const send = useSend(deps);
  const [reads, setReads] = useState<readonly Read[] | null | 'failed'>(null);
  useEffect(() => {
    let live = true;
    void (async () => {
      const standing = loaded(await send('GET', findingsPath()), readStanding, '');
      if (standing.kind !== 'ready') { if (live) setReads('failed'); return; }
      const rows = repositoryRows(standing.value, new Date()).slice(0, DEPENDENCY_REPOSITORIES);
      const all = await Promise.all(rows.map(async (row): Promise<Read> => {
        if (!row.result) return { row, classes: null };
        const detail = loaded(await send('GET', scanPath(row.result.scanId)), readScanDetail, '');
        return { row, classes: detail.kind === 'ready' ? detail.value.coverage?.classes ?? null : 'unread' };
      }));
      if (live) setReads(all);
    })();
    return () => { live = false; };
  }, [send]);
  return reads;
}

function WhatWasRead({ deps }: { readonly deps: PageDeps }): ReactElement {
  const reads = useWhatWasRead(deps);
  if (reads === null) return <Reading what="Reading what the scans read…" />;
  if (reads === 'failed') return <p className="ws-text ws-muted">What the scans read could not be read just now.</p>;
  if (!reads.length) return <p className="ws-text ws-muted">No repository is selected, so no manifest has been read.</p>;
  return (
    <>
      <table className="ws-table ws-only-wide">
        <caption className="ws-sr">Manifests, lockfiles and pipelines each repository's latest result read, and whether advisories were checked</caption>
        <thead>
          <tr><th scope="col">Repository</th><th scope="col">Manifests and build files</th><th scope="col">Lockfiles and pipelines</th><th scope="col">Advisories</th></tr>
        </thead>
        <tbody>
          {reads.map(read => (
            <tr key={read.row.assetId}>
              <th scope="row"><RepoName name={read.row.fullName} /></th>
              <td>{classCell(read, MANIFESTS)}</td><td>{classCell(read, LOCKS)}</td><td>Not checked</td>
            </tr>
          ))}
        </tbody>
      </table>
      <ul className="ws-cards ws-only-narrow" aria-label="What each repository's latest result read">
        {reads.map(read => (
          <li key={read.row.assetId} className="ws-mini">
            <p className="ws-row-title"><RepoName name={read.row.fullName} /></p>
            <p className="ws-row-meta">Manifests and build files: {classCell(read, MANIFESTS)}</p>
            <p className="ws-row-meta">Lockfiles and pipelines: {classCell(read, LOCKS)}</p>
            <p className="ws-row-meta">Advisories: not checked</p>
          </li>
        ))}
      </ul>
    </>
  );
}

export function DependenciesPage({ deps, link, scope }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly scope: FindingsScope }): ReactElement {
  return (
    <>
      <section className="ws-card" aria-labelledby="wsAdvisoriesTitle">
        <h2 className="ws-card-title" id="wsAdvisoriesTitle">Dependency advisories are not checked yet</h2>
        <Callout tone="serious">
          <p className="ws-text">
            No scan looks up the packages it lists in an advisory database yet, so a known vulnerability in a dependency is not reported anywhere in
            this workspace. That is not a clean result for dependencies.
          </p>
        </Callout>
        <p className="ws-text">
          The lookup is being built as a governed path, in which the service rather than the scanner asks advisory sources, within a quota for each
          scan. Until it is in place, there is no package inventory, advisory or software bill of materials here.
        </p>
        <h3 className="ws-subtitle">What the scans did read</h3>
        <WhatWasRead deps={deps} />
      </section>
      <FindingsPage deps={deps} link={link} scope={scope} />
    </>
  );
}
