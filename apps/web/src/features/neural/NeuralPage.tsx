/*
 * Workspace -> Neural: an investigation workbench over three sources, in two experiences (ADR-119). Code Security: how
 * this workspace's connections and repositories relate, from the asset overview, and, for each repository a reader
 * opens, how its commits, scans, findings, decisions, files, packages, advisories and recorded events relate, from the
 * plane's relationship read of it (workspace-graph.ts); or one advisory, finding or earlier result followed alone
 * (Investigation.tsx). Security Assessments: the workspace's sites, the proof and policy each is read under, the checks
 * of each and what they found (assessment-graph.ts), now or, for one site, over time (site-history.ts).
 *
 * All are looked at alike (Workbench.tsx). Nothing is aggregated or inferred here. What is shown is kept in the address
 * (neural-address.ts), so a reload, Back or a link from a finding, a scan, a result, a repository or a site opens it.
 *
 * Every read says when it was made and can be made again; one that fails takes nothing from what is shown, and says so.
 * One answered that there is nothing here for the reader any more takes away what it held, and says that.
 */
import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { OVERVIEW_PATH, readOverview } from '../assets/assets-model.ts';
import type { Answer, Overview } from '../assets/assets-model.ts';
import { Callout, Failed, Reading, When, formatInstant, heldBusy, heldNext, loaded, useHeld, useInTurn, useRecordAddress, useReturn, useSend } from '../assets/AssetPages.tsx';
import type { Held, Loaded, PageDeps, PageLinkOf, Send } from '../assets/AssetPages.tsx';
import { SCAN_STATES, SEVERITIES, categoryLabel, severityLabel, stateLabel as scanStateLabel } from '../code-security/scan-model.ts';
import { DISPOSITIONS, statusLabel } from '../code-security/standing-model.ts';
import { CHECKS_OFF, CLASSES, SITES_PAGE, SITES_PATH, SITE_SEVERITIES, classLabel, readAnswer, readHistory, readSiteList, severityLabel as siteSeverityLabel } from '../sites/sites-model.ts';
import type { PastAttempt, Site, SiteList } from '../sites/sites-model.ts';
import {
  ASSESSMENT_COLUMNS, ASSESSMENT_LANES, NO_ASSESSMENT_FILTERS, READINGS, assessmentFiltersSet, buildAssessmentGraph, knownBy as siteKnownBy, readingLabel, siteTelling, visibleAssessment
} from './assessment-graph.ts';
import type { AssessmentFilters, AssessmentNode } from './assessment-graph.ts';
import { bothMoments } from './bench-model.ts';
import type { BenchNode, GroupBy, Happening } from './bench-model.ts';
import { Choice, IconButton, KindToggles, Segments } from './bench-parts.tsx';
import { Investigation } from './Investigation.tsx';
import { advisoryTyped } from './investigation-model.ts';
import { NEURAL_PAGE, assessmentsSearch, codeSearch, investigateAdvisory, investigateFinding, investigationAddress, neuralAddress, openedFor } from './neural-address.ts';
import type { Experience, NeuralAddress } from './neural-address.ts';
import { boundText, readRelationships, relationshipsPath, unknownText } from './relationships-model.ts';
import type { Relationships } from './relationships-model.ts';
import { pastOf, triedChecks, triesPath } from './site-history.ts';
import type { SitePast } from './site-history.ts';
import type { Happened } from './TimeBar.tsx';
import { BenchFrame, Workbench, sideBySide, useWayBack } from './Workbench.tsx';
import type { Told } from './Workbench.tsx';
import {
  ALL_KINDS, CODE_COLUMNS, CODE_LANES, NODE_KINDS, NO_GRAPH_FILTERS, buildWorkspaceGraph, filtersSet, hubTelling, inOrder, kindLabel, knownBy, visibleGraph
} from './workspace-graph.ts';
import type { GraphFilters, ReadNote, WorkspaceNode } from './workspace-graph.ts';

const takeOverview = (answer: Answer | null): Loaded<Overview> => loaded(answer, readOverview, 'The repositories and connections could not be read, so none of them is shown.');
const takeRelationships = (answer: Answer | null): Loaded<Relationships> => loaded(answer, readRelationships, 'How its records relate could not be read, so none of them is shown.');
const takeSites = (answer: Answer | null): Loaded<SiteList> => readAnswer(answer, readSiteList, 'This workspace\'s sites could not be read, so none of them is shown.');
const ALL = 'all';
const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;
const nodeIn = (search: string): string | null => neuralAddress(search).node;
/* A record or a decision is told from its like by what it is about: "Repository added: granted · octo-owner/infra". */
const nameOf = (node: BenchNode): string => (node.kind === 'event' || node.kind === 'decision' ? `${node.label} · ${node.detail}` : node.label);

/* The records that give a time, the latest first: as the row of what happened, and as the timeline tells them. */
const dated = <N extends BenchNode>(nodes: readonly N[]): readonly Happening<N>[] => nodes.flatMap(node => (node.at ? [{ at: node.at, node, change: 'began' as const }] : [])).sort((a, b) => b.at.localeCompare(a.at));
const happenedOf = (nodes: readonly BenchNode[]): readonly Happened[] => dated(nodes).map(({ at, node }) => ({ key: node.id, at, said: `${node.word}: ${nameOf(node)}`, came: 0, went: 0 }));

/* When it was read, and the way to read it again. */
function ReadAt({ at, isBusy, again, what }: { readonly at: string | null; readonly isBusy: boolean; readonly again: () => void; readonly what: string }): ReactElement {
  return (
    <div className="ws-bench-read">
      <p className="ws-row-meta" role="status">{isBusy ? 'Refreshing…' : <>Last updated {at ? <When at={at} /> : null}</>}</p>
      <IconButton tool="refresh" name={`Refresh ${what}`} isOff={isBusy} onPress={again} />
    </div>
  );
}
/* What a read again could not bring, beside what is still shown. */
const Stale = ({ said }: { readonly said: string | null }): ReactElement | null =>
  (said ? <Callout tone="serious" alert><p className="ws-text">Refresh failed. {said} What is shown is as last updated.</p></Callout> : null);

/* ---- Code Security: a repository's own read ------------------------------------------------------------------------ */

/* A repository's relationships, read from its details. The button keeps the focus while it reads: it is off, and still there. */
function RepositoryRead({ held, onRead }: { readonly held: Held<Relationships> | null; readonly onRead: () => void }): ReactElement {
  const read = held?.read ?? null;
  const words = { loading: 'Reading how its records relate…', failed: held?.busy ? 'Refreshing…' : 'Try again', ready: held?.busy ? 'Refreshing…' : 'Refresh', none: 'Read how its records relate' };
  return (
    <div className="ws-neural-read">
      {read?.kind === 'ready' ? <p className="ws-row-meta">How its records relate is shown, as read <When at={read.value.asOf} />.</p> : null}
      {read?.kind === 'failed' ? <Callout tone="critical" alert><p className="ws-text">{read.said}</p></Callout> : null}
      <Stale said={held?.failed ?? null} />
      <button type="button" className="ws-neural-button" aria-disabled={held?.busy || undefined} onClick={() => { if (!held?.busy) onRead(); }}>{words[read?.kind ?? 'none']}</button>
    </div>
  );
}

/* What the hub comes to, in a sentence or two: what is opened, and what of it asks for somebody. */
function hubText(nodes: readonly WorkspaceNode[], opened: number): string {
  const of = (kind: WorkspaceNode['kind']): readonly WorkspaceNode[] => nodes.filter(one => one.kind === kind), repositories = plural(of('repository').length, 'repository', 'repositories');
  if (!opened) return `${repositories}, none of them opened yet. Press one to read how its commits, scans, findings, packages and records relate.`;
  const open = of('finding').filter(one => one.state === 'finding:open'), graves = SEVERITIES.flatMap(one => { const count = open.filter(found => found.severity === one).length; return count ? [`${count} ${severityLabel(one).toLowerCase()}`] : []; });
  const named = of('advisory').length;
  return [`${repositories}, ${opened} opened.`, open.length ? `${plural(open.length, 'open finding')}: ${graves.join(', ')}.` : 'No open finding in what is opened.', named > 0 && `${plural(named, 'advisory names', 'advisories name')} a package in it.`].filter(Boolean).join(' ');
}
/* What each opened repository's read left out, said plainly: the parts cut at their bound, and the parts not recorded. */
function HubSummary({ answer, notes }: { readonly answer: string; readonly notes: readonly ReadNote[] }): ReactElement {
  const partial = notes.filter(note => note.cut.length || note.unknown.length);
  return (
    <>
      <section><h3>What it comes to</h3><p className="ws-story-answer">{answer}</p></section>
      <section>
        <h3>What is not known</h3>
        {partial.length ? null : <p className="ws-text ws-muted">{notes.length ? 'Nothing is said to be missing from what was read.' : 'Nothing was opened yet, so nothing but the list of repositories was read.'}</p>}
        {partial.map(note => (
          <div key={note.assetId} className="ws-neural-part">
            <p className="ws-text"><b>{note.name}</b>, as read <When at={note.asOf} />:</p>
            <ul className="ws-list">
              {note.cut.length ? <li>This holds {note.cut.map(boundText).join(', ')}. The read stops there.</li> : null}
              {note.unknown.map(one => <li key={`${one.part}:${one.reason}`}>{unknownText(one)}</li>)}
            </ul>
          </div>
        ))}
      </section>
    </>
  );
}

const RELATION_CHOICES = Object.freeze([{ value: ALL, label: 'Recorded and inferred' }, { value: 'recorded', label: 'Recorded only' }] as const);
const HUB_GROUPS = Object.freeze([{ value: 'asset', label: 'Repository' }, { value: 'commit', label: 'Commit' }] as const);
const NO_PAST = 'This view keeps no past: it is what the workspace holds now. An advisory, a finding or a result that is followed alone has its time.';

function CodeSecurityNeural({ deps, link, head }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly head: ReactNode }): ReactElement {
  const send = useSend(deps);
  const [shown, setShown] = useState(() => neuralAddress(window.location.search));
  const look = useCallback((next: Partial<NeuralAddress>): void => setShown(now => ({ ...now, ...next })), []);
  const { filters } = shown;
  const overview = useHeld(send, OVERVIEW_PATH, takeOverview);
  /* Each repository opened, read once, and again only when the reader asks. What was read of them goes with the workspace's own list. */
  const [documents, setDocuments] = useState<ReadonlyMap<string, Held<Relationships>>>(new Map());
  const isListGone = overview.read.kind === 'failed' && overview.read.isGone === true;
  useEffect(() => { if (isListGone) setDocuments(new Map()); }, [isListGone]);
  /* Those the address names, opened once the overview says the workspace lists them. */
  const [waiting, setWaiting] = useState<readonly string[]>(() => [...new Set([...shown.opened, ...(filters.assetId === ALL ? [] : [filters.assetId])])]);
  const titleId = useId();
  const hub = overview.read.kind === 'ready' ? overview.read.value : null;
  const graph = useMemo(() => buildWorkspaceGraph({
    overview: hub, documents: new Map([...documents].flatMap(([assetId, { read }]) => (read.kind === 'ready' ? [[assetId, read.value] as const] : [])))
  }), [hub, documents]);

  const open = useCallback((assetId: string, again = false) => {
    const now = documents.get(assetId);
    if (now && (now.busy || !again)) return;
    setDocuments(held => new Map(held).set(assetId, heldBusy(held.get(assetId))));
    void (async () => {
      const answer = await send('GET', relationshipsPath(assetId));
      const next = takeRelationships(answer);
      setDocuments(held => new Map(held).set(assetId, heldNext(held.get(assetId) ?? heldBusy<Relationships>(undefined), next, answer)));
    })();
  }, [documents, send]);
  useEffect(() => {
    if (!hub || !waiting.length) return;
    const listed = new Set(hub.repositories.map(one => one.assetId));
    waiting.filter(one => listed.has(one)).forEach(one => open(one));
    setShown(now => (now.filters.assetId === ALL || listed.has(now.filters.assetId) ? now : { ...now, filters: { ...now.filters, assetId: ALL } }));
    setWaiting([]);
  }, [hub, waiting, open]);
  const assetOf = (id: string | null): string | null | undefined => graph.nodes.find(one => one.id === id)?.assetId;
  const opened = waiting.length ? waiting : openedFor([...documents.keys()], [assetOf(shown.toward), assetOf(shown.node)]);
  useRecordAddress(codeSearch({ ...shown, opened }), shown.node, nodeIn, sideBySide);

  const { again: overviewAgain } = overview;
  const readAgain = useCallback(() => { overviewAgain(); [...documents.keys()].forEach(one => open(one, true)); }, [overviewAgain, documents, open]);
  /* What is shown is as old as the oldest read in it, and coming back to it long after reads all of it again. */
  const readTimes = [overview, ...documents.values()].flatMap(one => (one.at ? [one.at] : [])).sort();
  const all = { at: readTimes[0] ?? null, busy: overview.busy || [...documents.values()].some(one => one.busy) };
  useReturn(all, readAgain);
  const leaves = useWayBack(hub !== null && !waiting.length && !all.busy);

  const told = useMemo((): Told<WorkspaceNode> => {
    const visible = visibleGraph(graph, filters), nodes = inOrder(visible.nodes, 'repository', SEVERITIES);
    const holders = new Map(graph.edges.filter(edge => edge.source.startsWith('connection:')).map(edge => [edge.target, edge.source] as const));
    /* What a narrow map begins at: a repository, which is what there is to press, and not the connection above it. */
    const first = graph.notes[0] ? `repository:${graph.notes[0].assetId}` : nodes.find(one => one.kind === 'repository')?.id ?? null;
    const rootOf = (node: WorkspaceNode | null): string | null => { if (!node) return first; const own = `repository:${node.assetId ?? ''}`; return node.kind === 'connection' ? null : holders.get(own) ?? (node.id === own ? null : own); };
    return {
      key: `hub ${[...filters.kinds].join()} ${filters.severity} ${filters.assetId} ${filters.state} ${filters.category} ${String(filters.inferred)}`, nodes, edges: visible.edges, ever: nodes, rootOf,
      pool: { nodes: graph.nodes, edges: filters.inferred ? graph.edges : graph.edges.filter(edge => edge.basis !== 'inferred') }, lanes: CODE_LANES, columns: CODE_COLUMNS, tellingBy: (by: GroupBy | null) => hubTelling(graph, by ?? 'asset'),
      beside: () => null, standing: null, isCompared: false
    };
  }, [graph, filters]);

  const heading = <h2 className="ws-sr" id={titleId} tabIndex={-1}>How this workspace connects</h2>;
  if (overview.read.kind === 'loading') return <BenchFrame source="hub" titleId={titleId} head={<>{heading}{head}</>}><Reading what="Reading how this workspace's records relate…" /></BenchFrame>;
  /* A read that failed is said with a way to ask again; what it would have held is not known, so nothing is called empty. */
  if (overview.read.kind === 'failed') return <BenchFrame source="hub" titleId={titleId} head={<>{heading}{head}</>}><Failed said={overview.read.said} retry={overview.again} busy={overview.busy} takesFocus={isListGone} /></BenchFrame>;
  if (!graph.nodes.length) {
    return (
      <BenchFrame source="hub" titleId={titleId} head={<>{heading}{head}</>}>
        <section className="ws-card ws-card-quiet">
          <h3 className="ws-card-title">Nothing to relate yet</h3>
          <p className="ws-text">This draws what the workspace holds: its GitHub connection, the repositories it lists and, for each one opened, its commits, scans, findings, decisions, packages and the records of each. Connect GitHub to start.</p>
          <div className="ws-actions">{link('/workspace/management/integrations', 'Go to Integrations')}</div>
        </section>
      </BenchFrame>
    );
  }
  const narrow = (change: Partial<GraphFilters>): void => look({ filters: { ...filters, ...change } });
  const unkinded = visibleGraph(graph, { ...filters, kinds: ALL_KINDS }).nodes, findings = graph.nodes.filter(one => one.kind === 'finding');
  const repositories = graph.nodes.filter(one => one.kind === 'repository').sort((a, b) => a.label.localeCompare(b.label));
  const states = [
    ...SCAN_STATES.map(state => ({ value: `scan:${state}`, label: `Scans: ${scanStateLabel(state).toLowerCase()}` })), ...DISPOSITIONS.map(state => ({ value: `finding:${state}`, label: `Findings: ${statusLabel(state).toLowerCase()}` }))
  ].map(one => ({ ...one, count: graph.nodes.filter(n => n.state === one.value).length })).filter(one => one.count > 0 || one.value === filters.state);
  const categories = [...new Set([...findings.flatMap(one => (one.category ? [one.category] : [])), ...(filters.category === ALL ? [] : [filters.category])])].sort();
  /* Each repository whose read failed is named: one with nothing here to show, and one shown as an earlier read had it. */
  const failing = [...documents].map(([assetId, one]) => ({ assetId, name: repositories.find(repository => repository.assetId === assetId)?.label ?? 'A repository', ...one }));
  const unread = failing.flatMap(one => (one.read.kind === 'failed' ? [{ ...one, said: one.read.said }] : []));
  const stale = [overview.failed, ...failing.map(one => (one.failed ? `${one.name}: ${one.failed}` : null))].filter(one => one !== null).join(' ') || null;
  const answer = hubText(graph.nodes, graph.notes.length), unopened = repositories.length - graph.notes.length;
  const missing = graph.notes.reduce((sum, note) => sum + note.unknown.length + (note.cut.length ? 1 : 0), 0);
  const wayOut = (node: WorkspaceNode): ReactNode => {
    const word = kindLabel(node.kind).toLowerCase();
    return <>{node.to ? link(node.to, `Open the ${word}`, `Open the ${word}: ${node.label}`) : null}{node.kind === 'finding' && node.assetId ? link(investigateFinding(node.assetId, node.id.slice(node.id.lastIndexOf('/') + 1)), 'Investigate this finding', `Investigate this finding: ${node.label}`) : null}
      {node.kind === 'advisory' ? link(investigateAdvisory(node.label, node.assetId), 'Investigate this advisory', `Investigate this advisory: ${node.label}`) : null}</>;
  };
  const unknownIn = (node: WorkspaceNode): readonly string[] => graph.notes.filter(note => note.assetId === node.assetId).flatMap(note => note.unknown.map(unknownText));
  return (
    <div className="ws-contents" onClickCapture={leaves}>
      <Workbench source="hub" name="How this workspace connects" titleId={titleId} looked={shown} look={look} told={told} placeholder="A name, rule, path or commit" isReading={all.busy || waiting.length > 0}
        head={<>{heading}{head}<ReadAt at={all.at} isBusy={all.busy} again={readAgain} what="the repositories and those opened" /></>}
        notices={stale || unread.length ? <><Stale said={stale} />{unread.map(one => <Failed key={one.assetId} said={`${one.name}: ${one.said}`} busy={one.busy} retry={() => open(one.assetId, true)} />)}</> : null}
        groupings={HUB_GROUPS} answer={answer} unknown={{ count: missing, first: [] }} summary={<HubSummary answer={answer} notes={graph.notes} />} legend={{ bases: ['observed', 'verified', 'inferred'], more: null }}
        nothing="No record is there under these filters." time={{ past: null, note: NO_PAST, events: happenedOf(told.nodes) }} timeline={{ entriesOf: dated, onMoment: null }} nameOf={nameOf}
        missing={`The record this address names is not in what was read. ${unread.length ? 'It may be of a repository that could not be read, as said above.' : 'It may be of an earlier scan than the one read, older than what one read holds, of a repository not opened here, or no longer kept.'}`}
        aside={shown.query && unopened > 0 ? <span className="ws-row-meta">{plural(unopened, 'repository is', 'repositories are')} not opened, and not searched.</span> : null}
        /* Opening a repository is the way from the overview to its detail. */
        onChoose={node => { if (node.kind === 'repository' && node.assetId) open(node.assetId); }}
        saidOf={node => ({
          sure: knownBy(node), scope: node.assetId ? repositories.find(one => one.assetId === node.assetId)?.label ?? 'One repository' : 'The whole of this workspace', unknown: unknownIn(node), unlinked: 'Nothing read is joined to it.', open: wayOut(node),
          actions: node.kind === 'repository' && node.assetId ? <RepositoryRead key={node.id} held={documents.get(node.assetId) ?? null} onRead={() => open(node.assetId as string, true)} /> : null
        })}
        filters={{
          set: filtersSet(filters), onClear: () => look({ filters: NO_GRAPH_FILTERS }), body: (
            <>
              <Choice label="Severity" value={filters.severity} onChange={severity => narrow({ severity })} options={[{ value: ALL, label: 'Any' }, ...SEVERITIES.map(one => ({ value: one, label: `${severityLabel(one)} (${findings.filter(found => found.severity === one).length})` }))]} />
              <Choice label="Category" value={filters.category} onChange={category => narrow({ category })} options={[{ value: ALL, label: 'Any' }, ...categories.map(one => ({ value: one, label: `${categoryLabel(one)} (${findings.filter(found => found.category === one).length})` }))]} />
              <Choice label="Repository" value={filters.assetId} options={[{ value: ALL, label: 'Any' }, ...repositories.map(one => ({ value: one.assetId ?? '', label: one.label }))]}
                /* Choosing it asks again after a read that failed. */
                onChange={assetId => { narrow({ assetId }); if (assetId !== ALL) open(assetId, documents.get(assetId)?.read.kind === 'failed'); }} />
              <Choice label="State" value={filters.state} onChange={state => narrow({ state })} options={[{ value: ALL, label: 'Any' }, ...states.map(one => ({ value: one.value, label: `${one.label} (${one.count})` }))]} />
              <Choice label="Relations" value={filters.inferred ? ALL : 'recorded'} onChange={value => narrow({ inferred: value === ALL })} options={RELATION_CHOICES} />
              <KindToggles kinds={NODE_KINDS} isShown={kind => filters.kinds.has(kind)} label={kindLabel} count={kind => unkinded.filter(one => one.kind === kind).length} onToggle={kind => narrow({ kinds: new Set(NODE_KINDS.filter(one => (one === kind) !== filters.kinds.has(one))) })} />
            </>
          )
        }} />
    </div>
  );
}

/* ---- Security Assessments ------------------------------------------------------------------------------------------ */

const CHECK_CHOICES = Object.freeze([{ value: ALL, label: 'Any' } as const, ...CLASSES.map(one => ({ value: one, label: classLabel(one) }))]);
const READING_CHOICES = Object.freeze([{ value: ALL, label: 'Any' } as const, ...READINGS.map(one => ({ value: one, label: readingLabel(one) }))]);
const SITE_GROUPS = Object.freeze([{ value: 'asset', label: 'Site' }] as const);

/* The recorded tries of one site's checks, one check after another; all of them or none, for what is missing would read as nothing found. */
type TriesRead = Loaded<SitePast>;
function useTries(send: Send, site: Site | null): { readonly read: TriesRead | null; readonly again: () => void } {
  const inTurn = useInTurn(send), [read, setRead] = useState<TriesRead | null>(null), [asked, setAsked] = useState(0);
  useEffect(() => {
    if (!site) { setRead(null); return undefined; }
    const held = { isOn: true };
    void (async () => {
      const answers = await Promise.all(triedChecks(site).map(async one => [one, readAnswer(await inTurn('GET', triesPath(site.assetId, one)), readHistory, 'The recorded tries of its checks could not be read.')] as const));
      if (!held.isOn) return;
      const failed = answers.map(([, one]) => one).find(one => one.kind !== 'ready');
      if (failed) { setRead(failed.kind === 'failed' ? failed : null); return; }
      const pages = answers.flatMap(([one, page]) => (page.kind === 'ready' ? [[one, page.value] as const] : []));
      setRead({ kind: 'ready', value: pastOf({ site, of: new Map(pages.map(([one, page]) => [one, page.attempts as readonly PastAttempt[]])), cut: pages.filter(([, page]) => page.nextCursor !== null).map(([one]) => one) }) });
    })();
    return () => { held.isOn = false; };
  }, [inTurn, site, asked]);
  return { read, again: useCallback(() => { setRead(null); setAsked(count => count + 1); }, []) };
}

/* What the sites come to: how many are proven, how many checks are current, and what they found. */
function sitesText(nodes: readonly AssessmentNode[]): string {
  const of = (kind: AssessmentNode['kind']): readonly AssessmentNode[] => nodes.filter(one => one.kind === kind), pending = of('site').filter(one => one.pending).length;
  const checks = of('check'), reading = (how: AssessmentNode['reading']): number => checks.filter(one => one.reading === how).length;
  const graves = SITE_SEVERITIES.flatMap(one => { const count = of('finding').filter(found => found.severity === one).length; return count ? [`${count} ${siteSeverityLabel(one).toLowerCase()}`] : []; });
  return [
    `${plural(of('site').length, 'site')}${pending ? `, ${pending} not proven` : ''}.`,
    checks.length > 0 && `${plural(checks.length, 'check')}: ${[[reading('current'), 'current'], [reading('old'), 'not current'], [reading('unread'), 'not read yet']].filter(([count]) => count).map(([count, word]) => `${count} ${word}`).join(', ')}.`,
    checks.length > 0 && (graves.length ? `${plural(of('finding').length, 'finding')}: ${graves.join(', ')}.` : 'No finding in what was read.')
  ].filter(Boolean).join(' ');
}
/* What stands in the place of the time while there is none: how the reading of it goes, or the way to it. */
function NoTime({ site, candidate, read, again, onSee }: { readonly site: Site | null; readonly candidate: Site | undefined; readonly read: TriesRead | null; readonly again: () => void; readonly onSee: (assetId: string) => void }): ReactElement {
  if (site && !read) return <>Reading the recorded tries of {site.target}…</>;
  if (read?.kind === 'failed') return <>{read.said} <button type="button" className="ws-neural-button" onClick={again}>Try again</button></>;
  if (site) return <>None of its checks was tried yet.</>;
  return candidate ? <button type="button" className="ws-neural-button" onClick={() => onSee(candidate.assetId)}>See {candidate.target} over time</button> : <>Choose a site to see how its checks were over time.</>;
}
const CHANGED = Object.freeze([['changed', 'changed'], ['began', 'appeared'], ['ended', 'ended'], ['same', 'unchanged'], ['untold', 'not known at both moments']] as const);

function AssessmentNeural({ deps, link, head }: { readonly deps: PageDeps; readonly link: PageLinkOf; readonly head: ReactNode }): ReactElement {
  const send = useSend(deps);
  const [shown, setShown] = useState(() => neuralAddress(window.location.search));
  const look = useCallback((next: Partial<NeuralAddress>): void => setShown(now => ({ ...now, ...next })), []);
  const { sites: filters, at, against, timeOf } = shown;
  const list = useHeld(send, SITES_PATH, takeSites);
  useReturn(list, list.again);
  const leaves = useWayBack(list.read.kind === 'ready');
  const titleId = useId(), sites = list.read.kind === 'ready' ? list.read.value : null;
  const site = useMemo(() => sites?.sites.find(one => one.assetId === timeOf) ?? null, [sites, timeOf]);
  const tries = useTries(send, site), past = tries.read?.kind === 'ready' ? tries.read.value : null;
  const whole = useMemo(() => buildAssessmentGraph(site ? [site] : sites?.sites ?? []), [sites, site]);
  /* The tries are read after the sites are, and one of them may have ended in between: it is part of now. */
  const now = [list.at ?? '', past?.steps.at(-1)?.at ?? ''].sort().at(-1) ?? '', moments = useMemo(() => (past && against ? bothMoments(now, at, against) : null), [past, now, at, against]);
  const comparison = useMemo(() => (past && moments ? past.between(...moments) : null), [past, moments]);
  const graph = useMemo(() => comparison ?? (past && at ? past.at(at) : whole), [comparison, past, at, whole]);
  useRecordAddress(assessmentsSearch(shown), shown.node, nodeIn, sideBySide);
  const told = useMemo((): Told<AssessmentNode> => {
    const visible = visibleAssessment(graph, filters), changed = comparison ? comparison.nodes.filter(one => one.change !== 'same' && one.change !== 'untold') : [];
    return {
      key: `sites ${timeOf ?? ''} ${filters.severity} ${filters.check} ${filters.reading}`, nodes: inOrder(visible.nodes, 'site', SITE_SEVERITIES), edges: visible.edges, ever: inOrder(past ? past.ever : visible.nodes, 'site', SITE_SEVERITIES),
      pool: { nodes: past ? past.ever : graph.nodes, edges: whole.edges }, lanes: ASSESSMENT_LANES, columns: ASSESSMENT_COLUMNS, tellingBy: () => siteTelling(whole), beside: () => null,
      rootOf: node => (node && node.kind !== 'site' ? `site:${node.assetId}` : null), standing: changed.length ? new Set(changed.map(one => one.id)) : null, isCompared: comparison !== null
    };
  }, [graph, whole, past, comparison, filters, timeOf]);

  const heading = <h2 className="ws-sr" id={titleId} tabIndex={-1}>How this workspace&apos;s sites are assessed</h2>;
  if (list.read.kind === 'loading') return <BenchFrame source="sites" titleId={titleId} head={<>{heading}{head}</>}><Reading what="Reading this workspace's sites…" /></BenchFrame>;
  if (list.read.kind === 'failed') return <BenchFrame source="sites" titleId={titleId} head={<>{heading}{head}</>}><Failed said={list.read.said} retry={list.again} busy={list.busy} takesFocus={list.read.isGone} /></BenchFrame>;
  const isOff = sites?.checks === 'off';
  if (!whole.nodes.length) {
    return (
      <BenchFrame source="sites" titleId={titleId} head={<>{heading}{head}</>}>
        <section className="ws-card ws-card-quiet">
          <h3 className="ws-card-title">No site to relate yet</h3>
          <p className="ws-text">This draws the sites this workspace registered, the proof and policy each is read under, its checks and what they found. {isOff ? CHECKS_OFF : 'Register a site and prove you control it to start.'}</p>
          <div className="ws-actions">{link(SITES_PAGE, 'Go to Domains & sites')}</div>
        </section>
      </BenchFrame>
    );
  }
  const narrow = (change: Partial<AssessmentFilters>): void => look({ sites: { ...filters, ...change } }), found = graph.nodes.filter(one => one.kind === 'finding');
  const timeline = past?.happened ?? null, ids = (nodes: readonly AssessmentNode[]): ReadonlySet<string> => new Set(nodes.map(one => one.id));
  const compared = comparison && moments ? `From ${formatInstant(moments[0], true)} to ${at === null ? 'now' : formatInstant(moments[1], true)}: ${CHANGED.filter(([change]) => comparison.count[change]).map(([change, word]) => `${comparison.count[change]} ${word}`).join(', ')}.${comparison.count.passed ? ` ${plural(comparison.count.passed, 'finding')} came and went in between.` : ''}` : null;
  const step = past?.steps.find(one => one.at === at), asItWas = past && at ? `As it was ${formatInstant(at, true)}${step?.said ? `: ${step.said}` : ''}.` : null;
  const unread = whole.nodes.filter(one => one.kind === 'check' && one.reading !== 'current'), answer = compared ?? asItWas ?? sitesText(graph.nodes);
  /* The site whose time can be read: the one of the record chosen, or the only one there is. */
  const chosen = whole.nodes.find(one => one.id === shown.node), every = sites?.sites ?? [], candidate = every.find(one => one.assetId === chosen?.assetId) ?? (every.length === 1 ? every[0] : undefined);
  const leaveTime = (): void => look({ timeOf: null, at: null, against: null });
  const note = <NoTime site={site} candidate={candidate} read={tries.read} again={tries.again} onSee={assetId => look({ timeOf: assetId })} />;
  return (
    <div className="ws-contents" onClickCapture={leaves}>
      <Workbench source="sites" name="How this workspace's sites are assessed" titleId={titleId} looked={shown} look={look} told={told} placeholder="A site, check, finding or rule" isReading={list.busy || (site !== null && !tries.read)}
        head={<>{heading}{head}<ReadAt at={list.at} isBusy={list.busy} again={list.again} what="this workspace's sites" /></>}
        notices={list.failed || isOff ? <><Stale said={list.failed} />{isOff ? <Callout tone="serious"><p className="ws-text">{CHECKS_OFF}</p></Callout> : null}</> : null}
        groupings={SITE_GROUPS} answer={answer} unknown={{ count: unread.length, first: [] }} legend={{ bases: ['observed', 'verified'], more: null }} nothing="No check or finding matches these filters."
        aside={site ? <button type="button" className="ws-neural-button" onClick={leaveTime}>{site.target} alone: show every site</button> : null}
        summary={(
          <>
            <section><h3>What it comes to</h3><p className="ws-story-answer">{answer}</p></section>
            <section><h3>What is not known</h3>{unread.length ? <ul className="ws-list">{unread.map(one => <li key={one.id}>{one.label} of {whole.nodes.find(other => other.id === `site:${one.assetId}`)?.label}: {one.status.toLowerCase()}</li>)}</ul> : <p className="ws-text ws-muted">Every check that the policies allow is current.</p>}
              {whole.nodes.some(one => one.pending) ? <p className="ws-row-meta">A site not proven is joined to nothing, because no check is read for it.</p> : null}</section>
            {past ? <section><h3>What an earlier moment cannot show</h3><ul className="ws-list">{past.limits.map(one => <li key={one}>{one}</li>)}</ul></section> : null}
          </>
        )}
        time={{
          past: past?.steps.length ? { steps: past.steps, at, against, onChange: look } : null, note, events: past ? past.steps.map(one => ({ ...one, key: one.at })).reverse() : happenedOf(told.nodes),
          ...(past && { onEvent: (one: Happened) => look({ at: one.at, against: null }) })
        }}
        timeline={{
          onMoment: past ? moment => look({ at: moment, against: null }) : null,
          entriesOf: nodes => { if (!timeline) return dated(nodes); const held = past ? ids(visibleAssessment({ nodes: past.ever, edges: [] }, filters).nodes) : ids(nodes); return timeline.filter(one => held.has(one.node.id) && (!moments || (one.at > moments[0] && one.at <= moments[1])) && (moments || !at || one.at <= at)); }
        }}
        nameOf={one => one.label} missing="The record this address names is not in what was read. Its site may have been removed, or a later read no longer shows it."
        saidOf={node => ({
          sure: siteKnownBy(node), scope: whole.nodes.find(one => one.id === `site:${node.assetId}`)?.label ?? 'One site', unknown: unread.filter(one => one.assetId === node.assetId).map(one => `${one.label}: ${one.status.toLowerCase()}`),
          unlinked: node.pending ? 'Not linked: control of this name is not proven, so nothing about it is read.' : 'Nothing read is joined to it.', open: link(node.to, 'Open in Domains & sites', `Open in Domains & sites: ${node.label}`),
          absent: graph.nodes.some(one => one.id === node.id) ? null : 'It is not there at the moment that is looked at. What is told of it here is what was read last.',
          actions: site || node.pending ? null : <button type="button" className="ws-neural-button" onClick={() => look({ timeOf: node.assetId })}>See this site over time</button>
        })}
        filters={{
          set: assessmentFiltersSet(filters), onClear: () => look({ sites: NO_ASSESSMENT_FILTERS }), body: (
            <>
              <Choice label="Severity" value={filters.severity} onChange={severity => narrow({ severity })} options={[{ value: ALL, label: 'Any' }, ...SITE_SEVERITIES.map(one => ({ value: one, label: `${siteSeverityLabel(one)} (${found.filter(other => other.severity === one).length})` }))]} />
              <Choice label="Check" value={filters.check} onChange={check => narrow({ check })} options={CHECK_CHOICES} />
              <Choice label="Reading" value={filters.reading} onChange={next => narrow({ reading: next })} options={READING_CHOICES} />
            </>
          )
        }} />
    </div>
  );
}

/* ---- One question, followed from an advisory whose id is typed -------------------------------------------------- */

const MOST_TYPED = 64;
function AskAdvisory({ onAsk }: { readonly onAsk: (id: string) => void }): ReactElement {
  const ids = { field: useId(), help: useId() };
  const [typed, setTyped] = useState('');
  const [isRefused, setRefused] = useState(false);
  const submit = (): void => {
    const id = advisoryTyped(typed);
    if (id) onAsk(id); else setRefused(true);
  };
  return (
    <form className="ws-bench-ask" onSubmit={event => { event.preventDefault(); submit(); }}>
      <label className="ws-sr" htmlFor={ids.field}>Follow an advisory by its id</label>
      <input id={ids.field} className="ws-input" type="text" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={MOST_TYPED} placeholder="Follow GHSA-… or CVE-…" value={typed}
        aria-invalid={isRefused || undefined} aria-describedby={ids.help} onChange={event => { setTyped(event.target.value); setRefused(false); }} />
      <button type="submit" className="ws-neural-button">Investigate</button>
      <p className="ws-bench-refused" id={ids.help} role="status">{isRefused ? 'An advisory\'s id begins with a letter and holds letters, figures, dots and dashes, such as GHSA-xxxx-xxxx-xxxx or CVE-2026-12345.' : ''}</p>
    </form>
  );
}

/* ---- The page: one experience at a time ------------------------------------------------------------------------- */

const EXPERIENCES = Object.freeze([{ value: 'code', label: 'Code Security' }, { value: 'assessments', label: 'Security Assessments' }] as const);

/* Each experience stands on its own half of the workspace's assets: only what is served is offered, and nothing is asked of the other. */
export function NeuralPage({ deps, link, repositories, sites, workspaceId }: {
  readonly deps: PageDeps; readonly link: PageLinkOf; readonly repositories: boolean; readonly sites: boolean; readonly workspaceId: string;
}): ReactElement {
  /* One question of Code Security, where the address asks one; what is typed here is asked as a link to it would be. */
  const [asked, setAsked] = useState(() => ({ address: repositories ? investigationAddress(window.location.search) : null, isTyped: false }));
  const ask = (id: string): void => {
    window.history.pushState(null, '', investigateAdvisory(id));
    setAsked({ address: investigationAddress(window.location.search), isTyped: true });
  };
  if (asked.address) return <Investigation deps={deps} link={link} workspaceId={workspaceId} start={asked.address} takesFocus={asked.isTyped} />;
  return <Experiences deps={deps} link={link} repositories={repositories} sites={sites} onAsk={ask} />;
}

function Experiences({ deps, link, repositories, sites, onAsk }: {
  readonly deps: PageDeps; readonly link: PageLinkOf; readonly repositories: boolean; readonly sites: boolean; readonly onAsk: (id: string) => void;
}): ReactElement {
  const both = repositories && sites;
  const [named, setNamed] = useState<Experience>(() => neuralAddress(window.location.search).experience);
  const served: Experience = repositories ? 'code' : 'assessments', experience = both ? named : served;
  /* The other experience opens as it is with nothing chosen: a filter or a record of one means nothing in the other. */
  const change = (next: Experience): void => {
    if (next === experience) return;
    window.history.replaceState(window.history.state, '', next === 'code' ? NEURAL_PAGE : `${NEURAL_PAGE}?experience=${next}`);
    setNamed(next);
  };
  const head = <>{both ? <Segments name="Experience" value={experience} options={EXPERIENCES} onChange={change} /> : null}{experience === 'code' ? <AskAdvisory onAsk={onAsk} /> : null}</>;
  const page: Readonly<Record<Experience, () => ReactElement>> = { code: () => <CodeSecurityNeural deps={deps} link={link} head={head} />, assessments: () => <AssessmentNeural deps={deps} link={link} head={head} /> };
  return page[experience]();
}
