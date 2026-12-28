/*
 * Workspace -> Neural, in two experiences switched above the card (ADR-119). Code Security: how this workspace's
 * connections and repositories relate, from the asset overview, and, for each repository a reader opens, how its
 * commits, scans, findings, decisions, files, packages, advisories and recorded events relate, from the plane's
 * relationship read of it (workspace-graph.ts). Security Assessments: the workspace's sites, the proof and policy each
 * is read under, the checks of each and what they found (assessment-graph.ts). Nothing is aggregated or inferred here.
 *
 * Both are drawn alike (NeuralViews.tsx): a map, a list and a timeline of the same records. Choosing a record focuses
 * it: each view then shows only what it is part of, and its detail says each relation, what holds it, and leads to the
 * record at its other end; a second record chosen there shows how the two are joined. What is shown is kept in the
 * address (neural-address.ts), so a reload, Back or a link from a finding, a scan, a repository or a site opens it.
 *
 * Every read says when it was made and can be made again; one that fails takes nothing from what is shown, and says so.
 * One answered that there is nothing here for the reader any more takes away what it held, and says that.
 *
 * An address that asks one question, from an advisory or a finding, opens that alone (Investigation.tsx); an advisory's
 * id can be typed here to ask it.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { flushSync } from 'react-dom';

import { OVERVIEW_PATH, readOverview } from '../assets/assets-model.ts';
import type { Answer, Overview } from '../assets/assets-model.ts';
import { Callout, Failed, Freshness, Reading, When, heldBusy, heldNext, loaded, useHeld, useRecordAddress, useReturn, useSend } from '../assets/AssetPages.tsx';
import type { Held, Loaded, PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import { SCAN_STATES, SEVERITIES, categoryLabel, severityLabel, stateLabel as scanStateLabel } from '../code-security/scan-model.ts';
import { DISPOSITIONS, statusLabel } from '../code-security/standing-model.ts';
import { ASSESSMENT_COLUMNS, NO_ASSESSMENT_FILTERS, READINGS, assessmentFiltersSet, assessmentFocus, assessmentKindLabel, buildAssessmentGraph, readingLabel, visibleAssessment } from './assessment-graph.ts';
import type { AssessmentFilters, AssessmentNode } from './assessment-graph.ts';
import { Investigation } from './Investigation.tsx';
import { advisoryTyped } from './investigation-model.ts';
import { NEURAL_PAGE, assessmentsSearch, codeSearch, investigateAdvisory, investigationAddress, neuralAddress, openedFor } from './neural-address.ts';
import type { Experience, View } from './neural-address.ts';
import {
  Choice, KindToggles, NeuralFilters, NeuralKey, NeuralView, PathTo, RecordDetail, returnTo, searchSaid, sideBySide, usualView
} from './NeuralViews.tsx';
import type { Drawn } from './NeuralViews.tsx';
import { boundText, readRelationships, relationshipsPath, unknownText } from './relationships-model.ts';
import type { Relationships } from './relationships-model.ts';
import {
  ALL_KINDS, CODE_COLUMNS, NODE_KINDS, NO_GRAPH_FILTERS, buildWorkspaceGraph, filtersSet, focusOf, kindLabel, pathBetween, relationsOf, searchNodes, visibleGraph
} from './workspace-graph.ts';
import type { GraphFilters, ReadNote } from './workspace-graph.ts';
import { CHECKS_OFF, CLASSES, SITES_PAGE, SITES_PATH, SITE_SEVERITIES, classLabel, readAnswer, readSiteList, severityLabel as siteSeverityLabel } from '../sites/sites-model.ts';
import type { SiteList } from '../sites/sites-model.ts';

const takeOverview = (answer: Answer | null): Loaded<Overview> => loaded(answer, readOverview, 'The repositories and connections could not be read, so none of them is shown.');
const takeRelationships = (answer: Answer | null): Loaded<Relationships> => loaded(answer, readRelationships, 'How its records relate could not be read, so none of them is shown.');
const takeSites = (answer: Answer | null): Loaded<SiteList> => readAnswer(answer, readSiteList, 'This workspace\'s sites could not be read, so none of them is shown.');
const ALL = 'all';
const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;

const nodeIn = (search: string): string | null => neuralAddress(search).node;

/* What stands above the views while a record is in focus: what is shown of the rest, and the way back to all of it. */
function FocusLine({ name, count, onLeave }: { readonly name: string; readonly count: number; readonly onLeave: () => void }): ReactElement {
  return (
    <div className="ws-neural-focus">
      <p className="ws-text">Showing <b>{name}</b> and what is connected to it: {plural(count, 'record')}.</p>
      <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={onLeave}>Show everything</button>
    </div>
  );
}

/* The record an address names is not among those read: said, never drawn and never taken for one that holds nothing. */
function Missing({ why, onLeave }: { readonly why: string; readonly onLeave: () => void }): ReactElement {
  return (
    <Callout tone="info">
      <p className="ws-text">The record this address names is not in what was read. {why}</p>
      <div className="ws-actions"><button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={onLeave}>Show everything</button></div>
    </Callout>
  );
}

/* ---- Code Security: a repository's own read, and how two records are joined ------------------------------------- */

/*
 * A repository's relationships, read from its detail. The button keeps focus while it reads (aria-disabled, not
 * disabled, which would drop it); what is read for the first time is what the reader asked for, so focus goes to that.
 */
function RepositoryRead({ held, onRead }: { readonly held: Held<Relationships> | null; readonly onRead: () => void }): ReactElement {
  const asked = useRef(false);
  const said = useRef<HTMLParagraphElement>(null);
  const read = held?.read ?? null;
  useEffect(() => {
    if (!asked.current || read?.kind !== 'ready') return;
    asked.current = false;
    said.current?.focus();
  }, [read]);
  const words = { loading: 'Reading how its records relate…', failed: held?.busy ? 'Reading again…' : 'Read it again', ready: held?.busy ? 'Reading again…' : 'Read again', none: 'Read how its records relate' };
  return (
    <div className="ws-neural-read">
      {read?.kind === 'ready' ? <p className="ws-text ws-muted" ref={said} tabIndex={-1}>How its records relate is shown, as read <When at={read.value.asOf} />.</p> : null}
      {read?.kind === 'failed' ? <Callout tone="critical" alert><p className="ws-text">{read.said}</p></Callout> : null}
      {held?.failed ? <Callout tone="serious" alert><p className="ws-text">{held.failed} What is shown is from the read before, and may no longer be so.</p></Callout> : null}
      <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={held?.busy || undefined}
        onClick={() => { if (held?.busy) return; asked.current = read?.kind !== 'ready'; onRead(); }}>{words[read?.kind ?? 'none']}</button>
    </div>
  );
}

/* A record or a decision is told from its like by what it is about: "Repository added: granted · octo-owner/infra". */
const nameOf = (node: Pick<Drawn<string>, 'kind' | 'label' | 'detail'>): string => (node.kind === 'event' || node.kind === 'decision' ? `${node.label} · ${node.detail}` : node.label);

/* What one opened repository's read left out, said plainly: the parts cut at their bound, and the parts not recorded. */
function ReadNotes({ notes }: { readonly notes: readonly ReadNote[] }): ReactElement | null {
  const partial = notes.filter(note => note.cut.length || note.unknown.length);
  if (!partial.length) return null;
  return (
    <Callout tone="warning">
      {partial.map(note => (
        <details key={note.assetId} className="ws-text ws-neural-part">
          <summary><b>{note.name}</b> is shown in part, as read <When at={note.asOf} />: {plural(note.unknown.length + (note.cut.length ? 1 : 0), 'reason')}</summary>
          <ul>
            {note.cut.length ? <li>Partial: this holds {note.cut.map(boundText).join(', ')}; the read stops there.</li> : null}
            {note.unknown.map(one => <li key={`${one.part}:${one.reason}`}>Not known: {unknownText(one)}</li>)}
          </ul>
        </details>
      ))}
    </Callout>
  );
}

const RELATION_CHOICES = Object.freeze([{ value: ALL, label: 'Recorded and inferred' }, { value: 'recorded', label: 'Recorded only' }] as const);

function CodeSecurityNeural({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const [start] = useState(() => neuralAddress(window.location.search));
  const overview = useHeld(send, OVERVIEW_PATH, takeOverview);
  /* Each repository opened, read once, and again only when the reader asks. What was read of them goes with the workspace's own list. */
  const [documents, setDocuments] = useState<ReadonlyMap<string, Held<Relationships>>>(new Map());
  const isListGone = overview.read.kind === 'failed' && overview.read.isGone === true;
  useEffect(() => { if (isListGone) setDocuments(new Map()); }, [isListGone]);
  /* Those the address names, opened once the overview says the workspace lists them. */
  const [waiting, setWaiting] = useState<readonly string[]>(() => [...new Set([...start.opened, ...(start.filters.assetId === ALL ? [] : [start.filters.assetId])])]);
  const [filters, setFilters] = useState<GraphFilters>(start.filters);
  const [query, setQuery] = useState(start.query);
  const [selected, setSelected] = useState<string | null>(start.node);
  const [toward, setToward] = useState<string | null>(start.toward);
  const [byRule, setByRule] = useState(false);
  const [usual] = useState(usualView);
  const [chosenView, setChosenView] = useState<View | null>(start.view);
  const [said, setSaid] = useState('');
  const card = useRef<HTMLElement>(null);
  const title = useRef<HTMLHeadingElement>(null);
  const ids = { title: useId(), search: useId() };
  const view = chosenView ?? usual;

  const hub = overview.read.kind === 'ready' ? overview.read.value : null;
  const graph = useMemo(() => buildWorkspaceGraph({
    overview: hub, documents: new Map([...documents].flatMap(([assetId, { read }]) => (read.kind === 'ready' ? [[assetId, read.value] as const] : [])))
  }), [hub, documents]);
  const visible = useMemo(() => visibleGraph(graph, filters), [graph, filters]);
  const edges = useMemo(() => (filters.inferred ? graph.edges : graph.edges.filter(edge => edge.basis !== 'inferred')), [graph, filters.inferred]);
  const node = useMemo(() => graph.nodes.find(one => one.id === selected) ?? null, [graph, selected]);
  const path = useMemo(() => {
    if (!node || !toward) return null;
    return pathBetween(graph.nodes, graph.edges, node.id, toward) ?? (byRule ? pathBetween(graph.nodes, graph.edges, node.id, toward, true) : null);
  }, [graph, node, toward, byRule]);
  /* In focus: what the record is part of among what the filters show, and every record of the path asked for. */
  const shownNodes = useMemo(() => {
    if (!node) return visible.nodes;
    const within = visible.nodes.includes(node) ? visible.nodes : graph.nodes;
    const kept = new Set([...focusOf(within, edges, node.id).nodes, ...(path?.nodeIds ?? [])]);
    return graph.nodes.filter(one => kept.has(one.id));
  }, [graph, visible, edges, node, path]);
  const shownEdges = useMemo(() => {
    const kept = new Set(shownNodes.map(one => one.id));
    const onPath = new Set((path?.edges ?? []).map(edge => edge.id));
    return graph.edges.filter(edge => kept.has(edge.source) && kept.has(edge.target) && (filters.inferred || edge.basis !== 'inferred' || onPath.has(edge.id)));
  }, [graph, filters.inferred, shownNodes, path]);
  const matches = useMemo(() => (query.trim() ? searchNodes(shownNodes, query) : null), [shownNodes, query]);
  const pathNodes = useMemo(() => (path ? new Set(path.nodeIds) : null), [path]);

  const open = useCallback((assetId: string, again = false) => {
    const now = documents.get(assetId);
    if (now && (now.busy || !again)) return;
    setDocuments(held => new Map(held).set(assetId, heldBusy(held.get(assetId))));
    void (async () => {
      const answer = await send('GET', relationshipsPath(assetId));
      const next = takeRelationships(answer);
      const here = card.current?.contains(document.activeElement) ?? false;
      flushSync(() => setDocuments(held => new Map(held).set(assetId, heldNext(held.get(assetId) ?? heldBusy<Relationships>(undefined), next, answer))));
      /* What had the focus may be gone with what was read before: the detail's name takes it, or the card's, and not nothing. */
      if (here && document.activeElement === document.body) (card.current?.querySelector<HTMLElement>('.ws-neural-detail h3') ?? title.current)?.focus();
    })();
  }, [documents, send]);
  useEffect(() => {
    if (!hub || !waiting.length) return;
    const listed = new Set(hub.repositories.map(one => one.assetId));
    waiting.filter(one => listed.has(one)).forEach(one => open(one));
    setFilters(now => (now.assetId === ALL || listed.has(now.assetId) ? now : { ...now, assetId: ALL }));
    setWaiting([]);
  }, [hub, waiting, open]);
  const opened = waiting.length ? waiting : openedFor([...documents.keys()], [graph.nodes.find(one => one.id === toward)?.assetId, node?.assetId]);
  useRecordAddress(codeSearch({ view: chosenView, query, filters, opened, node: selected, toward }), selected, nodeIn, sideBySide);

  const choose = useCallback((id: string) => {
    const next = graph.nodes.find(one => one.id === id);
    setSelected(id);
    setToward(null);
    setByRule(false);
    if (next) setSaid(`Focused on ${kindLabel(next.kind).toLowerCase()} ${next.label}.`);
    /* Opening a repository is the way from the overview to its detail. */
    if (next?.kind === 'repository' && next.assetId) open(next.assetId);
  }, [graph, open]);
  const leave = (): void => {
    const from = sideBySide() ? null : selected;
    setSelected(null);
    setToward(null);
    setSaid('Showing everything.');
    returnTo(from, ids.search);
  };
  /* A filter keeps the record in focus while it still shows it; when it does not, that is said. */
  const narrow = (change: Partial<GraphFilters>): void => {
    const next = { ...filters, ...change };
    setFilters(next);
    if (!node || visibleGraph(graph, next).nodes.includes(node)) return;
    setSelected(null);
    setToward(null);
    setSaid(`${node.label} is not in what these filters show, so it is no longer in focus.`);
  };
  /* The record in focus is not in what was read again, as a package of an earlier scan is not once a newer one is read: said to a screen reader too, and by its name only where what it was read from is still kept. */
  const inFocus = useRef<{ readonly label: string; readonly assetId: string | null } | null>(null);
  useEffect(() => {
    const was = inFocus.current;
    const isKept = hub !== null && (!was?.assetId || documents.get(was.assetId)?.read.kind === 'ready');
    if (selected && !node && was) setSaid(`${isKept ? was.label : 'The record that was in focus'} is not in what was just read, so it is no longer in focus.`);
    inFocus.current = node;
  }, [node, selected, hub, documents]);
  const { again: overviewAgain } = overview;
  const readAgain = useCallback(() => { overviewAgain(); [...documents.keys()].forEach(one => open(one, true)); }, [overviewAgain, documents, open]);
  /* What is shown is as old as the oldest read in it, and coming back to it long after reads all of it again. */
  const readTimes = [overview, ...documents.values()].flatMap(one => (one.at ? [one.at] : [])).sort();
  const all = { at: readTimes[0] ?? null, busy: overview.busy || [...documents.values()].some(one => one.busy) };
  useReturn(all, readAgain);

  if (overview.read.kind === 'loading') return <Reading what="Reading how this workspace's records relate…" />;
  /* A read that failed is said with a way to ask again; what it would have held is not known, so nothing is called empty. */
  if (overview.read.kind === 'failed') return <Failed said={overview.read.said} retry={overview.again} busy={overview.busy} takesFocus={isListGone} />;
  if (!graph.nodes.length) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby={ids.title}>
        <h2 className="ws-card-title" id={ids.title}>Nothing to relate yet</h2>
        <p className="ws-text">This draws what the workspace holds: its GitHub connection, the repositories it lists and, for each one opened, its commits, scans, findings, decisions, packages and the records of each. Connect GitHub to start.</p>
        <div className="ws-actions">{link('/workspace/management/integrations', 'Go to Integrations')}</div>
      </section>
    );
  }
  const unkinded = visibleGraph(graph, { ...filters, kinds: ALL_KINDS }).nodes;
  const findings = graph.nodes.filter(one => one.kind === 'finding');
  const repositories = graph.nodes.filter(one => one.kind === 'repository').sort((a, b) => a.label.localeCompare(b.label));
  const states = [
    ...SCAN_STATES.map(state => ({ value: `scan:${state}`, label: `Scans: ${scanStateLabel(state).toLowerCase()}` })),
    ...DISPOSITIONS.map(state => ({ value: `finding:${state}`, label: `Findings: ${statusLabel(state).toLowerCase()}` }))
  ].map(one => ({ ...one, count: graph.nodes.filter(n => n.state === one.value).length })).filter(one => one.count > 0 || one.value === filters.state);
  const categories = [...new Set([...findings.flatMap(one => (one.category ? [one.category] : [])), ...(filters.category === ALL ? [] : [filters.category])])].sort();
  const set = filtersSet(filters);
  const { busy } = all;
  const noneFound = (filters.severity !== ALL || filters.category !== ALL) && findings.length > 0 && !unkinded.some(one => one.kind === 'finding');
  const held = node?.kind === 'repository' && node.assetId ? documents.get(node.assetId) ?? null : null;
  /* The repository chosen in the filter, while it is first read. */
  const first = node === null && documents.get(filters.assetId)?.read.kind === 'loading';
  /* Each repository whose read failed is named: one with nothing here to show, and one shown as an earlier read had it. The detail of one in focus says its own. */
  const failing = [...documents].filter(([, one]) => one !== held).map(([assetId, one]) => ({ assetId, name: repositories.find(repository => repository.assetId === assetId)?.label ?? 'A repository', ...one }));
  const unread = failing.flatMap(one => (one.read.kind === 'failed' ? [{ ...one, said: one.read.said }] : []));
  const again = [overview.failed, ...failing.map(one => (one.failed ? `${one.name}: ${one.failed}` : null))].filter(one => one !== null);
  return (
    <section className="ws-card ws-neural" aria-labelledby={ids.title} ref={card} data-detail={node ? 'true' : 'false'}>
      <div className="ws-block-head">
        <h2 className="ws-card-title" id={ids.title} ref={title} tabIndex={-1}>How this workspace connects</h2>
        <p className="ws-text ws-muted">
          {plural(graph.nodes.length, 'record')} and {plural(graph.edges.length, 'relation')}, with {graph.notes.length ? plural(graph.notes.length, 'repository', 'repositories') : 'no repository'} opened.
          {graph.notes.length ? null : ' Choose a repository to read how its commits, scans, findings, packages and records relate.'}
        </p>
      </div>
      <Freshness held={{ ...all, failed: again.join(' ') || null }} again={readAgain} what="the repositories and those opened" />
      <ReadNotes notes={graph.notes} />
      <NeuralFilters searchId={ids.search} query={query} placeholder="A name, rule, path or commit" onQuery={setQuery} set={set} view={view} onView={setChosenView}
        onClear={() => { setQuery(''); narrow(NO_GRAPH_FILTERS); }}>
        <Choice label="Severity" value={filters.severity} onChange={severity => narrow({ severity })}
          options={[{ value: ALL, label: 'Any' }, ...SEVERITIES.map(one => ({ value: one, label: `${severityLabel(one)} (${findings.filter(found => found.severity === one).length})` }))]} />
        <Choice label="Category" value={filters.category} onChange={category => narrow({ category })}
          options={[{ value: ALL, label: 'Any' }, ...categories.map(one => ({ value: one, label: `${categoryLabel(one)} (${findings.filter(found => found.category === one).length})` }))]} />
        <Choice label="Repository" value={filters.assetId} options={[{ value: ALL, label: 'Any' }, ...repositories.map(one => ({ value: one.assetId ?? '', label: one.label }))]}
          onChange={assetId => {
            narrow({ assetId });
            /* Choosing it asks again after a read that failed. */
            if (assetId !== ALL) open(assetId, documents.get(assetId)?.read.kind === 'failed');
          }} />
        <Choice label="State" value={filters.state} onChange={state => narrow({ state })}
          options={[{ value: ALL, label: 'Any' }, ...states.map(one => ({ value: one.value, label: `${one.label} (${one.count})` }))]} />
        <Choice label="Relations" value={filters.inferred ? ALL : 'recorded'} onChange={value => narrow({ inferred: value === ALL })} options={RELATION_CHOICES} />
        <KindToggles kinds={NODE_KINDS} isShown={kind => filters.kinds.has(kind)} label={kindLabel} count={kind => unkinded.filter(one => one.kind === kind).length}
          onToggle={kind => narrow({ kinds: new Set(NODE_KINDS.filter(one => (one === kind) !== filters.kinds.has(one))) })} />
      </NeuralFilters>
      {first ? <Reading what="Reading how this repository's records relate…" /> : null}
      {unread.map(one => <Failed key={one.assetId} said={`${one.name}: ${one.said}`} busy={one.busy} retry={() => open(one.assetId, true)} />)}
      {selected && !node && !waiting.length && !busy ? (
        <Missing onLeave={leave} why={unread.length ? 'It may be of a repository that could not be read, as said above.' : 'It may be of an earlier scan than the one read, older than what one read holds, of a repository not opened here, or no longer kept.'} />
      ) : null}
      <p className="ws-row-meta" role="status">{noneFound ? 'No finding of the repositories opened matches these filters.' : searchSaid(query, matches?.size ?? 0, repositories.length - graph.notes.length)}</p>
      {node ? <FocusLine name={node.label} count={shownNodes.length} onLeave={leave} /> : null}
      {/* Said to a screen reader; the focus is in view already, in the line above and in the detail. */}
      <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
      <div className="ws-neural-body" data-detail={node ? 'true' : 'false'}>
        <NeuralView columns={CODE_COLUMNS} view={view} nodes={shownNodes} edges={shownEdges} selected={selected} path={pathNodes} matches={matches} onSelect={choose} />
        {node ? (
          <RecordDetail kind={kindLabel(node.kind)} node={node} back="Back to the records" onBack={leave} onSelect={choose} nameOf={nameOf}
            open={node.to ? link(node.to, `Open the ${kindLabel(node.kind).toLowerCase()}`, `Open the ${kindLabel(node.kind).toLowerCase()}: ${node.label}`) : null}
            actions={node.kind === 'repository' && node.assetId ? <RepositoryRead key={node.id} held={held} onRead={() => open(node.assetId as string, true)} /> : null}
            relations={relationsOf(graph.nodes, edges, node.id)} unlinked="Nothing read is joined to it.">
            {go => (
              <PathTo nodes={graph.nodes} columns={CODE_COLUMNS} choices={visible.nodes.filter(one => one.id !== node.id)} placeholder="Choose a record" toward={toward}
                onToward={id => { setToward(id); setByRule(false); }} path={path} reading={busy || waiting.length > 0} byRule={byRule} onByRule={() => setByRule(true)} onSelect={go}
                wordOf={one => kindLabel(one.kind)} nameOf={nameOf} />
            )}
          </RecordDetail>
        ) : null}
      </div>
      <NeuralKey bases={['observed', 'verified', 'inferred']} view={view} />
    </section>
  );
}

/* ---- Security Assessments ------------------------------------------------------------------------------------------ */

const CHECK_CHOICES = Object.freeze([{ value: ALL, label: 'Any' } as const, ...CLASSES.map(one => ({ value: one, label: classLabel(one) }))]);
const READING_CHOICES = Object.freeze([{ value: ALL, label: 'Any' } as const, ...READINGS.map(one => ({ value: one, label: readingLabel(one) }))]);

function AssessmentNeural({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const [start] = useState(() => neuralAddress(window.location.search));
  const list = useHeld(send, SITES_PATH, takeSites);
  useReturn(list, list.again);
  const [filters, setFilters] = useState<AssessmentFilters>(start.sites);
  const [query, setQuery] = useState(start.query);
  const [selected, setSelected] = useState<string | null>(start.node);
  const [usual] = useState(usualView);
  const [chosenView, setChosenView] = useState<View | null>(start.view);
  const [said, setSaid] = useState('');
  const ids = { title: useId(), search: useId() };
  const view = chosenView ?? usual;
  const sites = list.read.kind === 'ready' ? list.read.value : null;
  const graph = useMemo(() => buildAssessmentGraph(sites?.sites ?? []), [sites]);
  const visible = useMemo(() => visibleAssessment(graph, filters), [graph, filters]);
  const node = useMemo(() => graph.nodes.find(one => one.id === selected) ?? null, [graph, selected]);
  const shown = useMemo(() => {
    if (!node) return visible;
    const within = visible.nodes.includes(node) ? visible : graph;
    const kept = assessmentFocus(within.edges, node.id);
    return { nodes: within.nodes.filter(one => kept.has(one.id)), edges: within.edges.filter(edge => kept.has(edge.source) && kept.has(edge.target)) };
  }, [graph, visible, node]);
  const matches = useMemo(() => (query.trim() ? searchNodes(shown.nodes, query) : null), [shown, query]);
  useRecordAddress(assessmentsSearch({ view: chosenView, query, sites: filters, node: selected }), selected, nodeIn, sideBySide);
  const choose = useCallback((id: string) => {
    const next = graph.nodes.find(one => one.id === id);
    setSelected(id);
    if (next) setSaid(`Focused on ${assessmentKindLabel(next.kind).toLowerCase()} ${next.label}.`);
  }, [graph]);
  const leave = (): void => {
    const from = sideBySide() ? null : selected;
    setSelected(null);
    setSaid('Showing everything.');
    returnTo(from, ids.search);
  };
  const narrow = (change: Partial<AssessmentFilters>): void => {
    const next = { ...filters, ...change };
    setFilters(next);
    if (!node || visibleAssessment(graph, next).nodes.includes(node)) return;
    setSelected(null);
    setSaid(`${node.label} is not in what these filters show, so it is no longer in focus.`);
  };

  if (list.read.kind === 'loading') return <Reading what="Reading this workspace's sites…" />;
  if (list.read.kind === 'failed') return <Failed said={list.read.said} retry={list.again} busy={list.busy} takesFocus={list.read.isGone} />;
  const off = sites?.checks === 'off';
  if (!graph.nodes.length) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby={ids.title}>
        <h2 className="ws-card-title" id={ids.title}>No site to relate yet</h2>
        <p className="ws-text">This draws the sites this workspace registered, the proof and policy each is read under, its checks and what they found. {off ? CHECKS_OFF : 'Register a site and prove you control it to start.'}</p>
        <div className="ws-actions">{link(SITES_PAGE, 'Go to Domains & sites')}</div>
      </section>
    );
  }
  const of = (kind: AssessmentNode['kind']): readonly AssessmentNode[] => graph.nodes.filter(one => one.kind === kind);
  const reading = (one: AssessmentNode['reading']): number => of('check').filter(check => check.reading === one).length;
  const set = assessmentFiltersSet(filters);
  return (
    <section className="ws-card ws-neural" aria-labelledby={ids.title} data-detail={node ? 'true' : 'false'}>
      <div className="ws-block-head">
        <h2 className="ws-card-title" id={ids.title}>How this workspace&apos;s sites are assessed</h2>
        <p className="ws-text ws-muted">
          {plural(of('site').length, 'site')} ({of('site').filter(one => one.pending).length} not proven), {plural(of('check').length, 'check')} ({reading('current')} current
          {reading('unread') ? `, ${reading('unread')} not read yet` : ''}) and {plural(of('finding').length, 'finding')}.
          {of('site').some(one => one.pending) ? ' A site not proven is joined to nothing, because no check is read for it.' : null}
        </p>
      </div>
      {off ? <Callout tone="serious"><p className="ws-text">{CHECKS_OFF}</p></Callout> : null}
      <Freshness held={list} again={list.again} what="this workspace's sites" />
      <NeuralFilters searchId={ids.search} query={query} placeholder="A site, check, finding or rule" onQuery={setQuery} set={set} view={view} onView={setChosenView} onClear={() => { setQuery(''); narrow(NO_ASSESSMENT_FILTERS); }}>
        <Choice label="Severity" value={filters.severity} onChange={severity => narrow({ severity })}
          options={[{ value: ALL, label: 'Any' }, ...SITE_SEVERITIES.map(one => ({ value: one, label: `${siteSeverityLabel(one)} (${of('finding').filter(found => found.severity === one).length})` }))]} />
        <Choice label="Check" value={filters.check} onChange={check => narrow({ check })} options={CHECK_CHOICES} />
        <Choice label="Reading" value={filters.reading} onChange={next => narrow({ reading: next })} options={READING_CHOICES} />
      </NeuralFilters>
      {selected && !node ? <Missing onLeave={leave} why="Its site may have been removed, or a later read no longer shows it." /> : null}
      <p className="ws-row-meta" role="status">{set && !visible.nodes.length ? 'No check or finding matches these filters.' : searchSaid(query, matches?.size ?? 0)}</p>
      {node ? <FocusLine name={node.label} count={shown.nodes.length} onLeave={leave} /> : null}
      <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
      <div className="ws-neural-body" data-detail={node ? 'true' : 'false'}>
        <NeuralView columns={ASSESSMENT_COLUMNS} view={view} nodes={shown.nodes} edges={shown.edges} selected={selected} path={null} matches={matches} onSelect={choose} />
        {node ? (
          <RecordDetail kind={assessmentKindLabel(node.kind)} node={node} back="Back to the records" onBack={leave} onSelect={choose} nameOf={one => one.label}
            open={link(node.to, 'Open in Domains & sites', `Open in Domains & sites: ${node.label}`)} relations={relationsOf(graph.nodes, graph.edges, node.id)}
            unlinked={node.pending ? 'Not linked: control of this name is not proven, so nothing about it is read.' : 'Nothing read is joined to it.'} />
        ) : null}
      </div>
      <NeuralKey bases={['observed', 'verified']} view={view} />
    </section>
  );
}

/* ---- One question, followed from an advisory whose id is typed -------------------------------------------------- */

function AskAdvisory({ onAsk }: { readonly onAsk: (id: string) => void }): ReactElement {
  const ids = { title: useId(), field: useId(), help: useId() };
  const [typed, setTyped] = useState('');
  const [isRefused, setRefused] = useState(false);
  const submit = (): void => {
    const id = advisoryTyped(typed);
    if (id) onAsk(id); else setRefused(true);
  };
  return (
    <section className="ws-card ws-neural-ask" aria-labelledby={ids.title}>
      <div>
        <h2 className="ws-subtitle" id={ids.title}>Follow one advisory</h2>
        <p className="ws-row-meta" id={ids.help}>To the versions it names here, the earlier results it put in doubt and what became of them. A finding is followed from its own page.</p>
      </div>
      <form className="ws-neural-ask-form" onSubmit={event => { event.preventDefault(); submit(); }}>
        <label className="ws-sr" htmlFor={ids.field}>The advisory&apos;s id</label>
        <input id={ids.field} className="ws-input" type="text" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={64} placeholder="GHSA-… or CVE-…" value={typed}
          aria-invalid={isRefused || undefined} aria-describedby={ids.help} onChange={event => { setTyped(event.target.value); setRefused(false); }} />
        <button type="submit" className="ws-btn ws-btn-primary">Investigate</button>
      </form>
      <p className="ws-row-meta" role="status">{isRefused ? 'An advisory\'s id begins with a letter and holds letters, figures, dots and dashes, such as GHSA-xxxx-xxxx-xxxx or CVE-2026-12345.' : ''}</p>
    </section>
  );
}

/* ---- The page: one experience at a time ------------------------------------------------------------------------- */

const EXPERIENCES = Object.freeze([['code', 'Code Security'], ['assessments', 'Security Assessments']] as const);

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
  const served: Experience = repositories ? 'code' : 'assessments';
  const experience = both ? named : served;
  const label = useId();
  /* The other experience opens as it is with nothing chosen: a filter or a record of one means nothing in the other. */
  const change = (next: Experience): void => {
    if (next === experience) return;
    window.history.replaceState(window.history.state, '', next === 'code' ? NEURAL_PAGE : `${NEURAL_PAGE}?experience=${next}`);
    setNamed(next);
  };
  const page: Readonly<Record<Experience, ReactNode>> = { code: <CodeSecurityNeural deps={deps} link={link} />, assessments: <AssessmentNeural deps={deps} link={link} /> };
  return (
    <>
      {both ? (
        <div>
          <span className="ws-sr" id={label}>Experience</span>
          <div className="ws-toggles" role="group" aria-labelledby={label}>
            {EXPERIENCES.map(([one, words]) => <button key={one} type="button" className="ws-toggle" aria-pressed={experience === one} onClick={() => change(one)}>{words}</button>)}
          </div>
        </div>
      ) : null}
      {experience === 'code' ? <AskAdvisory onAsk={onAsk} /> : null}
      {page[experience]}
    </>
  );
}
