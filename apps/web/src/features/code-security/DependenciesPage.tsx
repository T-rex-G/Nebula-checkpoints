/*
 * Code Security -> Dependencies (NX-6, ADR-114; NX-9). The workspace's figures and its advisory matches, over at most
 * DEPENDENCY_REPOSITORIES of the counted repositories; then each of those in a line that opens to the package inventory of
 * its latest succeeded scan, how far each package was checked, its software bill of materials and what its owner allowed
 * to be asked; then the supply-chain findings Uranus makes from manifests, lockfiles and pipelines. Every statement is
 * the service's own (dependencies-model.ts): nothing reads as clean unless every package was checked with a complete answer.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { Parts } from '../../components/charts/marks.tsx';
import { About, Skeleton } from '../../components/controls.tsx';
import type { ActivityEvent } from '../activity/activity-model.ts';
import { useLiveActivity } from '../activity/use-live-activity.ts';
import { ASSETS_PAGE, NO_ANSWER, failureText } from '../assets/assets-model.ts';
import { Failed, Freshness, LeavesFocus, Meter, Outcome, Reading, Stat, StatusMark, When, WhenShort, afterAgain, goTo, loaded, succeeded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { agoText } from '../overview/overview-figures.ts';
import { MetricText } from '../overview/Panel.tsx';
import { Tile, Tiles, count } from '../overview/Tile.tsx';
import type { Opens } from '../overview/Tile.tsx';
import { repositoryRows } from '../overview/workspace-overview.ts';
import type { RepositoryRow } from '../overview/workspace-overview.ts';
import { NotKnown, RepoName } from './AssetCoverage.tsx';
import {
  SOURCES, UNCOVERED, advisoryLook, advisoryVerdict, allows, checkLabel, checkLook, comparedWith, conditionWords, consentBody, consentPath, consentWord, coverageLines, dependenciesPath, dependencyFigures,
  isCycloneDx, isGranted, judgedOf, kindLabel, lookupsLine, matching, namedComponents, namingOf, namings, packagesFirst, readDependencies, sbomName, sbomPath, scopeLines, sourceLabel
} from './dependencies-model.ts';
import type { Check, CheckKind, Consent, Dependencies, DependencyFigures, NamedComponent, Naming, Source } from './dependencies-model.ts';
import { FindingsPage, download } from './FindingsPage.tsx';
import type { FindingsScope } from './FindingsPage.tsx';
import { AdvisoryMatches, MATCHES_ID, NOT_NARROWED, SOURCES_ID } from './KnownAdvisories.tsx';
import type { Narrowing } from './KnownAdvisories.tsx';
import { advisorySeverity, isAwaited, knownLimits, knownVerdict, matchesOf, ratings } from './known-model.ts';
import type { Match } from './known-model.ts';
import { shortCommit } from './scan-model.ts';
import { ShareBar } from './ShareBar.tsx';
import { findingsPath, readStanding } from './standing-model.ts';
import { useAskAgain } from './use-ask-again.ts';

export const DEPENDENCY_REPOSITORIES = 12;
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

/* What the deployment's own feed says of a version, or that it does not cover it, then what a third party said where one was asked: two sources, each under its own name. */
function AdvisoryCell({ component, isCovered, consent }: { readonly component: NamedComponent; readonly isCovered: boolean; readonly consent: Consent | null }): ReactElement {
  return (
    <span className="ws-cell-stack">
      {component.named.map(one => {
        const { label, look } = advisorySeverity(one);
        return <StatusMark key={one.judgementId} look={look}>{label}, {one.uncertain ? 'may be affected' : 'affected'}: {one.advisoryId}</StatusMark>;
      })}
      {isCovered ? null : <StatusMark look={UNCOVERED.look}>{UNCOVERED.label}</StatusMark>}
      <StatusMark look={advisoryLook(component)}>OSV: {checkLabel(component.advisory, allows(consent, 'advisory'))}</StatusMark>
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

/* As many packages as are drawn at once; more are asked for. */
const PACKAGES_SHOWN = 50;
const LONGEST_SEARCH = 100;
const EVERY = 'every';

/* The packages kept: found by a word, by ecosystem or by whether an advisory names them, and so many at a time. `sought` is the word they are first found by. */
function Packages({ d, sought }: { readonly d: Dependencies; readonly sought: string }): ReactElement {
  const { consent, fullName } = d;
  const [text, setText] = useState(sought);
  const [ecosystem, setEcosystem] = useState(EVERY);
  const [naming, setNaming] = useState<Naming | null>(null);
  const [most, setMost] = useState(PACKAGES_SHOWN);
  const [textId, ecosystemId] = [useId(), useId()];
  const counted = useRef<HTMLParagraphElement>(null);
  const all = useMemo(() => namedComponents(d), [d]);
  const ecosystems = useMemo(() => [...new Set(all.map(one => one.ecosystem))].sort((a, b) => a.localeCompare(b)), [all]);
  /* One that a new scan has no package of narrows nothing: the control that would undo it goes with it. */
  const only = ecosystems.includes(ecosystem) ? ecosystem : EVERY;
  const found = useMemo(() => matching(all, text).filter(one => only === EVERY || one.ecosystem === only), [all, text, only]);
  const judged = judgedOf(d);
  const compared = useMemo(() => comparedWith(judged), [judged]);
  const chosen = naming ? found.filter(one => namingOf(one, compared) === naming) : found;
  const shown = chosen.slice(0, most);
  const mark = (check: Check | null, kind: CheckKind): ReactElement => <StatusMark look={checkLook(check)}>{checkLabel(check, allows(consent, kind))}</StatusMark>;
  /* Where the feed says of none, that is said once above them all. */
  const advisories = (one: NamedComponent): ReactElement => <AdvisoryCell component={one} isCovered={compared?.(one) ?? true} consent={consent} />;
  return (
    <>
      <div className="ws-toolbar">
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={textId}>Find a package</label>
          <input id={textId} type="search" className="ws-input" value={text} maxLength={LONGEST_SEARCH} onChange={event => { setText(event.currentTarget.value); setMost(PACKAGES_SHOWN); }} />
        </div>
        {ecosystems.length > 1 ? (
          <div className="ws-field">
            <label className="ws-field-label" htmlFor={ecosystemId}>Ecosystem</label>
            <select id={ecosystemId} className="ws-select" value={only} onChange={event => { setEcosystem(event.target.value); setMost(PACKAGES_SHOWN); }}>
              <option value={EVERY}>Any</option>
              {ecosystems.map(one => <option key={one} value={one}>{one}</option>)}
            </select>
          </div>
        ) : null}
      </div>
      <ShareBar name="Packages by whether an advisory names them" shares={namings(found, judged, Boolean(d.known?.judged))} chosen={naming} onChoose={key => { setNaming(key); setMost(PACKAGES_SHOWN); }} />
      <p className="ws-text ws-muted" role="status" ref={counted} tabIndex={-1}>
        {shown.length < chosen.length ? `The first ${shown.length} of ${chosen.length} are listed.` : `${chosen.length} of ${all.length} ${all.length === 1 ? 'package is' : 'packages are'} listed.`}
      </p>
      {shown.length ? (
        <>
          <table className="ws-table ws-table-packages ws-only-wide">
            <caption className="ws-sr">Packages in {fullName}, with their advisory, licence and registry checks</caption>
            <thead>
              <tr>
                <th scope="col">Package and version</th><th scope="col">Dependency</th><th scope="col">Advisories</th><th scope="col">Licence</th><th scope="col">Registry</th>
              </tr>
            </thead>
            <tbody>
              {shown.map(one => (
                <tr key={one.ordinal}>
                  <th scope="row"><span className="ws-mono">{one.name} {one.version}</span><span className="ws-row-meta ws-under">{one.ecosystem}, in <span className="ws-mono">{one.path}</span></span></th>
                  <td>{kindLabel(one)}</td><td>{advisories(one)}</td><td>{mark(one.licence, 'licence')}</td><td>{mark(one.registry, 'registry')}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <ul className="ws-cards ws-only-narrow" aria-label={`Packages in ${fullName}`}>
            {shown.map(one => (
              <li key={one.ordinal} className="ws-mini">
                <p className="ws-row-title ws-mono">{one.name} {one.version}</p>
                <p className="ws-row-meta">{one.ecosystem} · {kindLabel(one)} · found in <span className="ws-mono">{one.path}</span></p>
                <p className="ws-row-meta">Advisories: {advisories(one)}</p>
                <p className="ws-row-meta">Licence: {mark(one.licence, 'licence')}</p>
                <p className="ws-row-meta">Registry: {mark(one.registry, 'registry')}</p>
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {shown.length < chosen.length ? (
        <LeavesFocus to={() => counted.current?.focus()}>
          <div className="ws-actions">
            <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => setMost(now => now + PACKAGES_SHOWN)}>Show {Math.min(PACKAGES_SHOWN, chosen.length - shown.length)} more</button>
          </div>
        </LeavesFocus>
      ) : null}
    </>
  );
}

/* The inventory of the latest succeeded scan: where it is from, how far it was compared and checked, and each package. */
function Inventory({ send, d, sought }: { readonly send: Send; readonly d: Dependencies; readonly sought: string }): ReactElement {
  const { scan, components, consent, known } = d;
  const lookups = lookupsLine(d.lookups);
  const judged = known?.judged;
  return (
    <>
      {scan ? (
        <dl className="ws-stats">
          <Stat label="From the scan of">
            <span className="ws-mono">{shortCommit(scan.commitSha)}</span><span className="ws-sr">, commit {scan.commitSha}</span>
          </Stat>
          <Stat label="Finished"><When at={scan.finishedAt} /></Stat>
          <Stat label="Repository read">{scan.coverageComplete ? 'In full' : 'In part'}</Stat>
          <Stat label="Packages kept" detail={`of ${scan.listed} listed`}>{scan.kept}</Stat>
          {known?.feed ? <Stat label="Compared with the feed" detail={judged && !judged.ofLatest ? 'packages of an earlier scan' : undefined}>{judged ? <When at={judged.judgedAt} /> : 'Not yet'}</Stat> : null}
        </dl>
      ) : null}
      {/* Two sources, each under its own name: the deployment's feed, and whoever the scan asked. */}
      {known?.feed ? <p className="ws-text"><b>Advisory feed: </b>{knownVerdict(known)}</p> : null}
      <p className="ws-text"><b>Lookups of the scan: </b>{advisoryVerdict(d)}</p>
      {scan?.inventory ? (
        <>
          <ul className="ws-list">
            {[...(known?.feed ? knownLimits(known) : []), ...scopeLines(scan), ...coverageLines(d.coverage, allows(consent, 'advisory')), ...(lookups ? [lookups] : [])].map(line => <li key={line}>{line}</li>)}
          </ul>
          <SbomDownload send={send} d={d} commitSha={scan.commitSha} />
        </>
      ) : null}
      {components.length ? <Packages d={d} sought={sought} /> : null}
    </>
  );
}

/* A repository in one line: how many packages, how many of them the feed was asked about, how many advisories name one, and what its list lacks. */
function Glance({ d }: { readonly d: Dependencies }): ReactElement {
  const { packages, compared, affected, possible } = dependencyFigures([d], 1);
  return (
    <>
      <span className="ws-dep-count">{packages === null ? <NotKnown why="packages not known" /> : <>{count(packages)} <span className="ws-row-meta">{packages === 1 ? 'package' : 'packages'}</span></>}</span>
      <span className="ws-dep-count ws-read">{packages && compared !== null ? <><Meter ratio={compared / packages} />{count(compared)}/{count(packages)} <span className="ws-row-meta">compared</span></> : null}</span>
      <span className="ws-dep-count">{affected === null ? null : <>{count(affected)} <span className="ws-row-meta">{affected === 1 ? 'advisory' : 'advisories'}{possible ? `, +${possible} may` : ''}</span></>}</span>
      <span className="ws-dep-notes ws-row-meta">{conditionWords(d).join(', ')}</span>
    </>
  );
}

/* What the page knows of one repository: its answer, when that came, and whether it is being asked for again. */
interface RepositoryRead { readonly state: Loaded<Dependencies>; readonly at: string | null; readonly asking: boolean }
/*
 * One repository's dependencies, read when the page opens and again after its consent changes or the page is `told` that
 * something of it was recorded; what is shown stays until the next answer, and a read again that fails is said above
 * it, with a way to ask again. What it reads it also tells the page, whose figures and list are of all of them.
 */
function RepositoryDependencies({ send, row, told, isOpen, sought, onRead }: {
  readonly send: Send; readonly row: RepositoryRow; readonly told: number; readonly onRead: (assetId: string, read: RepositoryRead) => void;
  /* Whether it is laid open from the start, where it is the one that was asked for or the only one, and the word its packages are found by. */
  readonly isOpen: boolean; readonly sought: string;
}): ReactElement {
  const [state, setState] = useState<Loaded<Dependencies>>({ kind: 'loading' });
  const [stale, setStale] = useState<string | null>(null);
  const [at, setAt] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const reload = useCallback(() => setAttempt(n => n + 1), []);
  useEffect(() => {
    let live = true;
    setAsking(true);
    void (async () => {
      const answer = await send('GET', dependenciesPath(row.assetId));
      if (!live) return;
      const read = loaded(answer, readDependencies, UNREADABLE);
      setState(now => afterAgain(now, read, answer));
      setStale(read.kind === 'failed' ? read.said : null);
      if (read.kind === 'ready') setAt(new Date().toISOString());
      setAsking(false);
    })();
    return () => { live = false; };
  }, [send, row.assetId, attempt, told]);
  useEffect(() => onRead(row.assetId, { state, at, asking }), [onRead, row.assetId, state, at, asking]);
  useAskAgain(!asking && state.kind === 'ready' && isAwaited(state.value.known), told, reload);
  const name = <h3 className="ws-dep-name"><RepoName name={row.fullName} /></h3>;
  return (
    /* Named by the repository as written: the heading's parts may wrap apart. */
    <section className="ws-dep" aria-label={row.fullName}>
      {state.kind === 'ready' ? null : <div className="ws-dep-line">{name}</div>}
      {state.kind === 'loading' ? <Reading what="Reading this repository's dependencies…" /> : null}
      {state.kind === 'failed' ? <Failed said={state.said} retry={reload} takesFocus={state.isGone} /> : null}
      {state.kind === 'ready' ? (
        <>
          {stale ? <Failed said={`Refresh failed. ${stale} What is shown below is as last updated.`} retry={reload} /> : null}
          <details className="ws-ids" open={isOpen}>
            <summary className="ws-dep-line">{name}<Glance d={state.value} /></summary>
            <div className="ws-opened">
              <Inventory send={send} d={state.value} sought={sought} />
              <details className="ws-ids">
                <summary>Third-party lookups: {consentWord(state.value.consent)}</summary>
                <div className="ws-opened"><ConsentBlock send={send} assetId={row.assetId} consent={state.value.consent} onChanged={reload} /></div>
              </details>
            </div>
          </details>
        </>
      ) : null}
    </section>
  );
}

const PACKAGES_ID = 'wsDependenciesTitle';
/* How old the data of the feed is, in a word, and whose it is; that there is a feed is told also where nothing says how old. */
function feedTile({ feed, asOf }: DependencyFigures, now: string): { readonly value: string | null; readonly change: ReactNode } {
  if (!feed?.takenAt) return { value: null, change: feed ? 'No feed taken yet' : 'No advisory feed' };
  if (!asOf) return { value: null, change: <>Taken <WhenShort at={feed.takenAt} /></> };
  return { value: agoText(asOf, now), change: feed.problem ? 'Latest file not taken' : feed.name };
}
/* As many severities as a tile has room to name; its bar has all of them. */
const GRAVEST = 2;
const NO_PACKAGE = 'No package is listed';
/* Why there is no figure: nobody compared anything, or nobody says what was compared. */
const uncomparedText = ({ compared, unsaid }: DependencyFigures): string => (!compared && unsaid ? 'Not known what was compared' : 'Nothing was compared');
/* How many of the packages the feed was not asked about, and of how many nobody knows it. */
function leftText({ packages, compared, unsaid }: DependencyFigures): string {
  const left = (packages ?? 0) - (compared ?? 0) - unsaid;
  return [left > 0 ? `${count(left)} not compared` : '', unsaid ? `${count(unsaid)} not known` : ''].filter(Boolean).join(', ') || 'All of them';
}
/* What the workspace depends on, in six figures; each leads to what it counts on this page. */
function Figures({ figures, matches, all, onMatches, onRepositories }: {
  readonly figures: DependencyFigures; readonly matches: readonly Match[]; readonly all: number; readonly onMatches: (state: Narrowing['state']) => void; readonly onRepositories: (isAffected: boolean) => void;
}): ReactElement {
  const { affected, possible, affectedIn, isAtLeast, packages, listed, inventories, compared } = figures;
  const press = (act: () => void): Opens => (content, name, className) => <button type="button" className={className} aria-label={name} onClick={act}>{content}</button>;
  const grave = ratings(matches.filter(one => one.isCertain));
  const said = grave.filter(one => one.count).slice(0, GRAVEST).map(one => `${one.count} ${one.label.toLowerCase()}`).join(', ');
  const { value: age, change } = feedTile(figures, new Date().toISOString());
  const isEmpty = packages === 0 && affected !== null;
  const why = isEmpty ? NO_PACKAGE : uncomparedText(figures);
  const none = compared ? 'None in what was compared' : 'None for certain';
  return (
    <Tiles name="Key figures">
      <Tile label="Advisory matches" value={affected} isAtLeast={isAtLeast && affected !== null} opens={affected ? press(() => onMatches('certain')) : null} see="See them in the list" change={said || (affected === null || isEmpty ? why : none)}
        about={<MetricText names={['Advisory matches']} />} drawing={affected ? <span className="ws-kpi-parts"><Parts parts={grave.map(one => ({ key: one.key, count: one.count, fill: one.look.severity ?? 'none' }))} /></span> : null} />
      <Tile label="May match" value={possible} isAtLeast={isAtLeast && possible !== null} opens={possible ? press(() => onMatches('possible')) : null} see="See them in the list" change={possible === null || isEmpty ? why : 'Version not certain'}
        about={<p>Advisories that may name a version in use, and none for certain: only a range is declared, or a version or a range is written in a form that is not compared here.</p>} />
      <Tile label="Repositories affected" value={affectedIn} isAtLeast={isAtLeast && affectedIn !== null} of={affectedIn === null ? undefined : all} opens={affectedIn ? press(() => onRepositories(true)) : null} see="See these repositories" change={`${count(inventories)} with an inventory`}
        about={<p>Repositories with a version that an advisory names for certain, out of those selected and still listed.</p>} />
      <Tile label="Packages" value={packages} opens={packages ? press(() => onRepositories(false)) : null} see="See them by repository" change={packages !== null && packages < listed ? `of ${count(listed)} listed` : `in ${count(inventories)} ${inventories === 1 ? 'repository' : 'repositories'}`}
        about={<p>The packages that each repository&apos;s latest successful scan listed from its manifests and lockfiles, added up over the repositories. None of them is seen installed or deployed.</p>} />
      <Tile label="Compared with the feed" value={compared} of={compared === null || !packages ? undefined : packages} opens={compared ? press(() => onRepositories(false)) : null} see="See by repository how many were" change={compared ? leftText(figures) : why}
        drawing={compared === null || !packages ? null : <span className="ws-kpi-parts"><Parts of={packages ?? 0} parts={[{ key: 'compared', count: compared, fill: 'ink' }]} /></span>}
        about={<p>Packages that the feed of advisories covers and was asked about. Of the others it is silent, and that is no good news.</p>} />
      <Tile label="Feed age" value={age} change={change} opens={figures.feed ? press(() => openFold(SOURCES_ID)) : null} see="See its sources and dates"
        about={<p>How old the oldest of the data is that these packages were compared with. What was published since is not in it.</p>} />
    </Tiles>
  );
}
/* Opens what is folded under this name, and goes on there. */
function openFold(id: string): void {
  const fold = document.getElementById(id);
  if (fold instanceof HTMLDetailsElement) fold.open = true;
  fold?.querySelector('summary')?.focus();
}

/* What a record changes of a repository's packages: a result published, or its packages judged again by the feed. */
const changesPackages = (event: ActivityEvent): boolean => event.stage === 'advisory' || event.reason === 'published';

function Repositories({ deps, link, workspaceId }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly workspaceId: string }): ReactElement {
  const send = useSend(deps);
  /*
   * The repository the address named when the page opened comes first, so it is among those shown whatever its place, and
   * a package named with it is looked for there. Both are read then and not later: the findings below change the address.
   */
  const [{ named, sought }] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return { named: params.get('repo'), sought: params.get('package')?.slice(0, LONGEST_SEARCH) ?? '' };
  });
  /* Where there are more repositories than are shown, the one that the reader asked for since. */
  const [asked, ask] = useState<string | null>(null);
  const askId = useId();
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
  /* What each repository shown last said, for the figures and the list of matches, which are of all of them. */
  const [reads, setReads] = useState<Readonly<Record<string, RepositoryRead>>>({});
  const onRead = useCallback((assetId: string, read: RepositoryRead) => setReads(now => ({ ...now, [assetId]: read })), []);
  const [narrowing, setNarrowing] = useState<Narrowing>(() => ({ ...NOT_NARROWED, assetId: named }));
  const [isAffectedOnly, setIsAffectedOnly] = useState(false);
  if (rows.kind === 'loading') return <><Reading what="Reading the workspace's repositories…" /><Shapes /></>;
  if (rows.kind === 'failed') return <Failed said={rows.said} retry={() => setAttempt(n => n + 1)} />;
  if (!rows.value.length) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby={PACKAGES_ID}>
        <h2 className="ws-card-title" id={PACKAGES_ID}>No repository selected</h2>
        <p className="ws-text">No repository is selected, so no package has been listed or checked. That is not a clean result.</p>
        <div className="ws-actions">{link(ASSETS_PAGE, 'Select repositories in Assets')}</div>
      </section>
    );
  }
  const first = asked ?? named;
  const shown = packagesFirst(rows.value, first).slice(0, DEPENDENCY_REPOSITORIES);
  const own = shown.flatMap(({ assetId }) => reads[assetId] ?? []);
  const read = own.flatMap(({ state }) => (state.kind === 'ready' ? [state.value] : []));
  const isRead = own.some(({ state }) => state.kind !== 'loading');
  const figures = dependencyFigures(read, rows.value.length);
  const isAffected = (assetId: string): boolean => (dependencyFigures(read.filter(one => one.assetId === assetId), 1).affected ?? 0) > 0;
  const at = own.flatMap(one => one.at ?? []).sort()[0] ?? null;
  return (
    <>
      <Freshness isAtTitle held={{ at, failed: null, busy: !own.length || own.some(one => one.asking) }} again={all} what="dependencies" />
      {isRead ? (
        <>
          <Figures figures={figures} matches={matchesOf(read)} all={rows.value.length} onMatches={state => { setNarrowing({ ...NOT_NARROWED, state }); goTo(MATCHES_ID); }}
            onRepositories={only => { setIsAffectedOnly(only); goTo(PACKAGES_ID); }} />
          <AdvisoryMatches read={read} chosen={rows.value.find(one => one.assetId === narrowing.assetId) ?? null} figures={figures} narrowing={narrowing} onNarrow={setNarrowing} link={link} />
        </>
      ) : <Shapes />}
      <section className="ws-card" aria-labelledby={PACKAGES_ID}>
        <div className="ws-card-head">
          <span className="ws-card-name">
            <h2 className="ws-card-title" id={PACKAGES_ID} tabIndex={-1}>Packages by repository</h2>
            <About of="Packages by repository"><p>The packages that each repository&apos;s latest successful scan listed from its manifests and lockfiles, and what the sources its owner allowed said about them. A package counts as checked only where the source answered; anything less is told as it is, never as clean.</p></About>
          </span>
          {isAffectedOnly ? <button type="button" className="ws-reset" onClick={() => { setIsAffectedOnly(false); goTo(PACKAGES_ID); }}>Affected only. Show all {shown.length}</button> : null}
        </div>
        {rows.value.length > shown.length ? (
          <div className="ws-notes ws-row-meta">
            <span>Showing {shown.length} of {rows.value.length} repositories: first those that an advisory names, then those with the most findings open.</span>
            <label htmlFor={askId}>Show one of the others first</label>
            <select id={askId} className="ws-select ws-select-quiet" value={asked ?? ''} onChange={event => ask(event.target.value || null)}>
              <option value="">None</option>
              {[...rows.value].sort((a, b) => a.fullName.localeCompare(b.fullName)).map(one => <option key={one.assetId} value={one.assetId}>{one.fullName}</option>)}
            </select>
          </div>
        ) : null}
        {/* One that is not among the affected is put out of sight and not away: it goes on being read. */}
        <div className="ws-deps ws-room">
          {shown.map(row => (
            <div key={row.assetId} hidden={isAffectedOnly && !isAffected(row.assetId)}>
              <RepositoryDependencies send={send} row={row} told={(told[''] ?? 0) + (told[row.assetId] ?? 0)} isOpen={shown.length === 1 || row.assetId === first} sought={row.assetId === named ? sought : ''} onRead={onRead} />
            </div>
          ))}
        </div>
      </section>
    </>
  );
}
/* Where the figures and the list will be. */
const Shapes = (): ReactElement => <Skeleton what="Reading packages and advisories…"><div className="ws-wait-kpis" /><div className="ws-wait-pair"><div /></div></Skeleton>;

export function DependenciesPage({ deps, link, scope, workspaceId }: {
  readonly deps: PageDeps; readonly link: PageLinkOf; readonly scope: FindingsScope; readonly workspaceId: string;
}): ReactElement {
  return (
    <>
      <Repositories deps={deps} link={link} workspaceId={workspaceId} />
      <FindingsPage deps={deps} link={link} scope={scope} />
    </>
  );
}
