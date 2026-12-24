/*
 * Code Security -> Dependencies (NX-6, ADR-114). For each counted repository, at most DEPENDENCY_REPOSITORIES of them:
 * what its owner allowed to be asked about its packages, the package inventory of its latest succeeded scan, how far
 * each package was checked against advisories, and its software bill of materials; then the supply-chain findings
 * Uranus makes from manifests, lockfiles and pipelines. Every statement is the service's own (dependencies-model.ts):
 * nothing reads as clean unless every package was checked with a complete answer.
 */
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import type { ReactElement } from 'react';

import type { ActivityEvent } from '../activity/activity-model.ts';
import { useLiveActivity } from '../activity/use-live-activity.ts';
import { NO_ANSWER, failureText } from '../assets/assets-model.ts';
import { Callout, Failed, Outcome, Reading, Stat, StatusChip, When, loaded, succeeded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { repositoryRows } from '../overview/workspace-overview.ts';
import type { RepositoryRow } from '../overview/workspace-overview.ts';
import { RepoName } from './AssetCoverage.tsx';
import {
  SOURCES, advisoryLook, advisoryVerdict, allows, checkLabel, checkLook, consentBody, consentPath, coverageLines, dependenciesPath, isCycloneDx, isGranted,
  kindLabel, lookupsLine, readDependencies, sbomName, sbomPath, scopeLines, sourceLabel
} from './dependencies-model.ts';
import type { Check, CheckKind, Component, Consent, Dependencies, Source } from './dependencies-model.ts';
import { FindingsPage, download } from './FindingsPage.tsx';
import type { FindingsScope } from './FindingsPage.tsx';
import { KnownAdvisories } from './KnownAdvisories.tsx';
import { isAwaited } from './known-model.ts';
import { shortCommit } from './scan-model.ts';
import { findingsPath, readStanding } from './standing-model.ts';

export const DEPENDENCY_REPOSITORIES = 12;
/* How soon the page asks whether a judgement that is due was made, a little after the service makes them, and how often. */
const ASK_AGAIN_MS = 6000;
const ASKED_MOST = 5;
/* The BOM is saved to be read by a person as well as a tool. */
const JSON_INDENT = 2;
const UNREADABLE = 'The answer about this repository\'s dependencies could not be read.';

/* What the owner allowed, and the owner's controls to grant or withdraw it; the plane refuses anyone else. */
function ConsentBlock({ send, assetId, consent, onChanged }: { readonly send: Send; readonly assetId: string; readonly consent: Consent | null; readonly onChanged: () => void }): ReactElement {
  const [chosen, setChosen] = useState<readonly Source[]>([]);
  const [registry, setRegistry] = useState(false);
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState('');
  const group = useId();
  /*
   * A button pressed keeps focus while its request is out (aria-disabled, not disabled, which would drop focus). Once
   * consent changes, Withdraw may go with it, so focus goes to this block's heading, where the outcome is said.
   */
  const heading = useRef<HTMLHeadingElement>(null);
  const body = consentBody(chosen, registry);
  const act = async (method: 'POST' | 'DELETE'): Promise<void> => {
    if (busy) return;
    setBusy(true);
    const answer = await send(method, consentPath(assetId), method === 'POST' ? body : undefined);
    setBusy(false);
    if (!answer) { setSaid(NO_ANSWER); return; }
    if (!succeeded(answer)) { setSaid(failureText(answer)); return; }
    setSaid(method === 'POST' ? 'Consent recorded. Later scans ask what it allows, where this deployment has lookups on.' : 'Consent withdrawn. No later scan asks any third party.');
    heading.current?.focus();
    onChanged();
  };
  const pick = (source: Source, on: boolean): void => setChosen(now => (on ? [...now, source] : now.filter(one => one !== source)));
  return (
    <>
      <h4 className="ws-subtitle" ref={heading} tabIndex={-1}>Consent to ask third parties</h4>
      {consent ? (
        <dl className="ws-stats">
          <Stat label="Sources allowed">{consent.sources.length ? consent.sources.map(sourceLabel).join(', ') : 'None'}</Stat>
          <Stat label="Package registries">{consent.registry ? 'Allowed' : 'Not allowed'}</Stat>
          <Stat label={isGranted(consent) ? 'Granted' : 'Withdrawn'}><When at={consent.decidedAt} />{consent.byYou ? ', by you' : ', by another owner'}</Stat>
        </dl>
      ) : <p className="ws-text">No consent has been given, so no package of this repository has been sent to any third party, and none was asked about.</p>}
      <p className="ws-text ws-muted">
        Granting lets the service send the names and versions of this repository&apos;s packages to the sources you tick, and to each package&apos;s own
        registry if you tick that. They are third parties, outside this workspace. Only an owner of the repository can grant or withdraw consent.
      </p>
      <form className="ws-form" onSubmit={event => { event.preventDefault(); void act('POST'); }}>
        <div className="ws-field" role="group" aria-labelledby={group}>
          <p className="ws-field-label" id={group}>Sources to ask</p>
          {SOURCES.map(source => (
            <label key={source} className="ws-text">
              <input type="checkbox" checked={chosen.includes(source)} onChange={event => pick(source, event.currentTarget.checked)} /> {sourceLabel(source)}
            </label>
          ))}
          <label className="ws-text">
            <input type="checkbox" checked={registry} onChange={event => setRegistry(event.currentTarget.checked)} /> Each package&apos;s registry
          </label>
        </div>
        <div className="ws-actions">
          <button type="submit" className="ws-btn ws-btn-primary ws-btn-small" disabled={!body} aria-disabled={busy || undefined}>{busy ? 'Saving…' : 'Grant consent'}</button>
          {isGranted(consent) ? (
            <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={busy || undefined} onClick={() => void act('DELETE')}>Withdraw consent</button>
          ) : null}
        </div>
      </form>
      <Outcome said={said} />
    </>
  );
}

function AdvisoryCell({ component, consent }: { readonly component: Component; readonly consent: Consent | null }): ReactElement {
  return (
    <span className="ws-cell-stack">
      <StatusChip look={advisoryLook(component)}>{checkLabel(component.advisory, allows(consent, 'advisory'))}</StatusChip>
      {component.advisories.length ? <span className="ws-mono">{component.advisories.join(', ')}</span> : null}
    </span>
  );
}

function SbomDownload({ send, d, commitSha }: { readonly send: Send; readonly d: Dependencies; readonly commitSha: string }): ReactElement {
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState('');
  const take = async (): Promise<void> => {
    if (busy) return;
    setBusy(true);
    const answer = await send('GET', sbomPath(d.assetId));
    setBusy(false);
    if (!answer) { setSaid(NO_ANSWER); return; }
    if (!succeeded(answer)) { setSaid(failureText(answer)); return; }
    if (!isCycloneDx(answer.body)) { setSaid('The bill of materials could not be read, so nothing was saved.'); return; }
    // shortcut: saves the parsed JSON re-serialised, not the served bytes; serve a raw body through Send if byte identity matters.
    download(sbomName(commitSha), 'application/vnd.cyclonedx+json', `${JSON.stringify(answer.body, null, JSON_INDENT)}\n`);
    setSaid('');
  };
  return (
    <>
      <div className="ws-actions">
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={busy || undefined} aria-label={`Download SBOM (CycloneDX 1.5): ${d.fullName}`}
          onClick={() => void take()}>{busy ? 'Reading…' : 'Download SBOM (CycloneDX 1.5)'}</button>
      </div>
      <Outcome said={said} />
    </>
  );
}

/* The inventory of the latest succeeded scan: where it is from, how far it was checked, and each package. */
function Inventory({ send, d }: { readonly send: Send; readonly d: Dependencies }): ReactElement {
  const { scan, components, consent } = d;
  const lookups = lookupsLine(d.lookups);
  const chip = (check: Check | null, kind: CheckKind): ReactElement => <StatusChip look={checkLook(check)}>{checkLabel(check, allows(consent, kind))}</StatusChip>;
  return (
    <>
      <h4 className="ws-subtitle">Packages</h4>
      {scan ? (
        <dl className="ws-stats">
          <Stat label="From the scan of">
            <span className="ws-mono">{shortCommit(scan.commitSha)}</span><span className="ws-sr">, commit {scan.commitSha}</span>
          </Stat>
          <Stat label="Finished"><When at={scan.finishedAt} /></Stat>
          <Stat label="Repository read">{scan.coverageComplete ? 'In full' : 'In part'}</Stat>
          <Stat label="Packages kept" detail={`of ${scan.listed} listed`}>{scan.kept}</Stat>
        </dl>
      ) : null}
      <p className="ws-summary">{advisoryVerdict(d)}</p>
      {scan?.inventory ? (
        <>
          <ul className="ws-list">
            {[...scopeLines(scan), ...coverageLines(d.coverage, allows(consent, 'advisory')), ...(lookups ? [lookups] : [])].map(line => <li key={line}>{line}</li>)}
          </ul>
          <SbomDownload send={send} d={d} commitSha={scan.commitSha} />
        </>
      ) : null}
      {components.length ? (
        <>
          <table className="ws-table ws-only-wide">
            <caption className="ws-sr">Packages in {d.fullName}, with their advisory, licence and registry checks</caption>
            <thead>
              <tr>
                <th scope="col">Package</th><th scope="col">Version</th><th scope="col">Ecosystem</th><th scope="col">Dependency</th>
                <th scope="col">Declared in</th><th scope="col">Advisories (OSV)</th><th scope="col">Licence</th><th scope="col">Registry</th>
              </tr>
            </thead>
            <tbody>
              {components.map(one => (
                <tr key={one.ordinal}>
                  <th scope="row" className="ws-mono">{one.name}</th><td className="ws-mono">{one.version}</td><td>{one.ecosystem}</td><td>{kindLabel(one)}</td>
                  <td className="ws-mono">{one.path}</td><td><AdvisoryCell component={one} consent={consent} /></td>
                  <td>{chip(one.licence, 'licence')}</td><td>{chip(one.registry, 'registry')}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <ul className="ws-cards ws-only-narrow" aria-label={`Packages in ${d.fullName}`}>
            {components.map(one => (
              <li key={one.ordinal} className="ws-mini">
                <p className="ws-row-title ws-mono">{one.name} {one.version}</p>
                <p className="ws-row-meta">{one.ecosystem} · {kindLabel(one)} · declared in <span className="ws-mono">{one.path}</span></p>
                <p className="ws-row-meta">Advisories (OSV): <AdvisoryCell component={one} consent={consent} /></p>
                <p className="ws-row-meta">Licence: {chip(one.licence, 'licence')}</p>
                <p className="ws-row-meta">Registry: {chip(one.registry, 'registry')}</p>
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </>
  );
}

/*
 * One repository's dependencies, read when the page opens and again after its consent changes or the page is `told` that
 * something of it was recorded; what is shown stays until the next answer, and a read again that fails is said above
 * it, with a way to ask again.
 */
function RepositoryDependencies({ send, row, told }: { readonly send: Send; readonly row: RepositoryRow; readonly told: number }): ReactElement {
  const [state, setState] = useState<Loaded<Dependencies>>({ kind: 'loading' });
  const [stale, setStale] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const reload = useCallback(() => setAttempt(n => n + 1), []);
  useEffect(() => {
    let live = true;
    void (async () => {
      const answer = await send('GET', dependenciesPath(row.assetId));
      if (!live) return;
      const read = loaded(answer, readDependencies, UNREADABLE);
      setState(now => (read.kind === 'failed' && now.kind === 'ready' ? now : read));
      setStale(read.kind === 'failed' ? read.said : null);
    })();
    return () => { live = false; };
  }, [send, row.assetId, attempt, told]);
  /* A judgement that changes nothing is not recorded, so nobody tells the page of it: while one is awaited it asks, a few times and no more. */
  const asked = useRef(0);
  useEffect(() => { asked.current = 0; }, [told]);
  const awaited = state.kind === 'ready' && isAwaited(state.value.known);
  useEffect(() => {
    if (!awaited || asked.current === ASKED_MOST) return undefined;
    const timer = setTimeout(() => { asked.current += 1; reload(); }, ASK_AGAIN_MS);
    return () => clearTimeout(timer);
  }, [awaited, state, reload]);
  return (
    /* Named by the repository as written: the heading's parts may wrap apart. */
    <section className="ws-block" aria-label={row.fullName}>
      <h3 className="ws-section-title"><RepoName name={row.fullName} /></h3>
      {state.kind === 'loading' ? <Reading what="Reading this repository's dependencies…" /> : null}
      {state.kind === 'failed' ? <Failed said={state.said} retry={reload} /> : null}
      {state.kind === 'ready' ? (
        <>
          {stale ? <Failed said={`${stale} What is shown below is from the earlier read.`} retry={reload} /> : null}
          <ConsentBlock send={send} assetId={row.assetId} consent={state.value.consent} onChanged={reload} />
          <KnownAdvisories known={state.value.known} fullName={row.fullName} />
          <Inventory send={send} d={state.value} />
        </>
      ) : null}
    </section>
  );
}

/* What a record changes of a repository's packages: a result published, or its packages judged again by the feed. */
const changesPackages = (event: ActivityEvent): boolean => event.stage === 'advisory' || event.reason === 'published';

function Repositories({ deps, workspaceId }: { readonly deps: PageDeps; readonly workspaceId: string }): ReactElement {
  const send = useSend(deps);
  const [rows, setRows] = useState<Loaded<readonly RepositoryRow[]>>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  /* How often each repository was told of; under '' how often all are to be read again. */
  const [told, setTold] = useState<Readonly<Record<string, number>>>({});
  const tell = useCallback((ids: readonly string[]) => setTold(now => ids.reduce((all, id) => ({ ...all, [id]: (all[id] ?? 0) + 1 }), now)), []);
  const all = (): void => tell(['']);
  useLiveActivity(rows.kind === 'ready' && rows.value.length ? workspaceId : null, null, {
    onOpen: all, onStale: all,
    onEvents: events => tell(events.filter(changesPackages).flatMap(event => event.assetId ?? []))
  });
  useEffect(() => {
    let live = true;
    void (async () => {
      const standing = loaded(await send('GET', findingsPath()), readStanding, 'The workspace\'s repositories could not be read, so nothing is shown.');
      if (live) setRows(standing.kind === 'ready' ? { kind: 'ready', value: repositoryRows(standing.value, new Date()) } : standing);
    })();
    return () => { live = false; };
  }, [send, attempt]);
  if (rows.kind === 'loading') return <Reading what="Reading the workspace's repositories…" />;
  if (rows.kind === 'failed') return <Failed said={rows.said} retry={() => setAttempt(n => n + 1)} />;
  if (!rows.value.length) return <p className="ws-text ws-muted">No repository is selected, so no package has been listed or checked.</p>;
  /* The one the address names comes first, so it is among those shown whatever its place. */
  const named = new URLSearchParams(window.location.search).get('repo');
  const shown = [...rows.value.filter(row => row.assetId === named), ...rows.value.filter(row => row.assetId !== named)].slice(0, DEPENDENCY_REPOSITORIES);
  return (
    <>
      {rows.value.length > shown.length ? (
        <Callout tone="info"><p className="ws-text">Showing the first {shown.length} of {rows.value.length} repositories; the others are not shown here.</p></Callout>
      ) : null}
      {shown.map(row => <RepositoryDependencies key={row.assetId} send={send} row={row} told={(told[''] ?? 0) + (told[row.assetId] ?? 0)} />)}
    </>
  );
}

export function DependenciesPage({ deps, link, scope, workspaceId }: {
  readonly deps: PageDeps; readonly link: PageLinkOf; readonly scope: FindingsScope; readonly workspaceId: string;
}): ReactElement {
  return (
    <>
      <section className="ws-card" aria-labelledby="wsDependenciesTitle">
        <h2 className="ws-card-title" id="wsDependenciesTitle">Packages and advisories</h2>
        <p className="ws-text">
          The packages each repository&apos;s latest successful scan listed from its manifests and lockfiles, and what the sources its owner allowed said
          about them. A package counts as checked only where the source answered; anything less is said as it is, never as clean.
        </p>
        <Repositories deps={deps} workspaceId={workspaceId} />
      </section>
      <FindingsPage deps={deps} link={link} scope={scope} />
    </>
  );
}
