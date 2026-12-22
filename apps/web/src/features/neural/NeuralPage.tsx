/*
 * Workspace -> Neural: how this workspace's connections and repositories relate, from the asset overview, and, for each
 * repository a reader opens, how its commits, scans, findings, decisions, files, packages, advisories and recorded
 * events relate, from the plane's relationship read of it (workspace-graph.ts). Nothing is aggregated or inferred here.
 *
 * Two views of the same nodes and relations: a map, to see the shape, panned by dragging, zoomed with its buttons or
 * Ctrl and the wheel, and fitted to what is shown (graph-camera.ts's framing); and a list, grouped by kind, which is
 * the way through by keyboard and screen reader. Choosing a node in either focuses it: both then show only what it is
 * part of, the detail beside them says each relation (observed, or inferred by its stated rule) and leads to the
 * node at its other end, and a second node chosen there shows the path between them. A solid line is observed, a
 * dashed one inferred. The camera moves smoothly only for a reader who allows motion.
 *
 * Two experiences, switched above the card (ADR-119): Code Security, the repositories' records above; and Security
 * Assessments, the workspace's sites, the checks read of each and what they found (assessment-graph.ts), drawn by the
 * same map, list and live region. A site not proven is shown pending and joined to nothing.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent, ReactElement } from 'react';

import { OVERVIEW_PATH, readOverview } from '../assets/assets-model.ts';
import type { Look, Overview } from '../assets/assets-model.ts';
import { Callout, Failed, Reading, StatusMark, When, loaded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import { SCAN_STATES, SEVERITIES, severityLabel, stateLabel as scanStateLabel } from '../code-security/scan-model.ts';
import type { Severity } from '../code-security/scan-model.ts';
import { DISPOSITIONS, statusLabel } from '../code-security/standing-model.ts';
import { CopyText } from '../code-security/FindingsPage.tsx';
import { ZOOM, zoomAround, zoomStep } from './graph-camera.ts';
import type { CameraTarget } from './graph-camera.ts';
import { short } from './graph-model.ts';
import { clamp } from './graph-scene.ts';
import {
  CODE_COLUMNS, NODE_H, NODE_KINDS, NODE_W, NO_GRAPH_FILTERS, buildWorkspaceGraph, focusOf, frameMap, kindLabel, layoutColumns, pathBetween, relationsOf, searchNodes,
  visibleGraph
} from './workspace-graph.ts';
import type { Columned, Columns, GraphFilters, NodeKind, ReadNote, Size, WorkspaceEdge, WorkspaceGraph, WorkspaceNode } from './workspace-graph.ts';
import { boundText, readRelationships, relationshipsPath, unknownText } from './relationships-model.ts';
import type { Relationships } from './relationships-model.ts';
import { ASSESSMENT_COLUMNS, assessmentFocus, assessmentKindLabel, buildAssessmentGraph } from './assessment-graph.ts';
import type { AssessmentGraph, AssessmentNode } from './assessment-graph.ts';
import { SITES_PAGE, SITES_PATH, readAnswer, readSites } from '../sites/sites-model.ts';
import type { Site } from '../sites/sites-model.ts';

const UNREAD_OVERVIEW = 'The repositories and connections could not be read, so none of them is shown.';
const UNREAD_RELATIONSHIPS = 'How its records relate could not be read, so none of them is shown.';

/* The overview, the hub every repository hangs from. `again` asks again. */
function useOverview(deps: PageDeps): { readonly overview: Loaded<Overview>; readonly again: () => void } {
  const send = useSend(deps);
  const [overview, setOverview] = useState<Loaded<Overview>>({ kind: 'loading' });
  const [asked, setAsked] = useState(0);
  const again = useCallback(() => { setOverview({ kind: 'loading' }); setAsked(n => n + 1); }, []);
  useEffect(() => {
    let live = true;
    void (async () => {
      const answer = await send('GET', OVERVIEW_PATH);
      if (live) setOverview(loaded(answer, readOverview, UNREAD_OVERVIEW));
    })();
    return () => { live = false; };
  }, [send, asked]);
  return { overview, again };
}

const valueOf = <T,>(read: Loaded<T>): T | null => (read.kind === 'ready' ? read.value : null);

/* How many records a search matched, said once something is searched for. */
function searchSaid(query: string, count: number): string {
  if (!query.trim()) return '';
  return `${count} ${count === 1 ? 'record matches' : 'records match'} the search.`;
}

/* What the map and the list draw of a node, whichever experience it is from. */
type Drawn<K extends string> = Columned & { readonly id: string; readonly kind: K; readonly detail: string; readonly look: Look };

/* ---- The map -------------------------------------------------------------------------------------------------- */

const HEAD_Y = -28;
const ZOOM_STEP = 1.25;
const WHEEL_STEP = 1.1;
/* A press that moves less than this is a click on what is under it, not a drag. */
const DRAG_SLOP = 4;
const LABEL_CHARS = 30;
const BEND = 0.5;


/* The curve from the right of one node to the left of another (or back, when the other stands to its left). */
function curve(from: { readonly x: number; readonly y: number }, to: { readonly x: number; readonly y: number }): string {
  const forward = to.x >= from.x;
  const x1 = forward ? from.x + NODE_W : from.x;
  const x2 = forward ? to.x : to.x + NODE_W;
  const y1 = from.y + NODE_H / 2;
  const y2 = to.y + NODE_H / 2;
  const reach = Math.max(Math.abs(x2 - x1) * BEND, NODE_W / 2);
  const out = forward ? reach : -reach;
  return `M${x1} ${y1} C${x1 + out} ${y1} ${x2 - out} ${y2} ${x2} ${y2}`;
}

function NeuralMap<K extends string, N extends Drawn<K>>({ columns, nodes, edges, selected, lit, matches, onSelect }: {
  readonly columns: Columns<K>; readonly nodes: readonly N[]; readonly edges: readonly WorkspaceEdge[]; readonly selected: string | null;
  readonly lit: ReadonlySet<string> | null; readonly matches: ReadonlySet<string>; readonly onSelect: (id: string) => void;
}): ReactElement {
  const stage = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<Size | null>(null);
  const [camera, setCamera] = useState<CameraTarget>({ zoom: 1, panX: 0, panY: 0 });
  const [dragging, setDragging] = useState(false);
  const press = useRef<{ readonly x: number; readonly y: number; readonly panX: number; readonly panY: number; moved: boolean } | null>(null);
  const layout = useMemo(() => layoutColumns(nodes, columns), [nodes, columns]);
  const at = useMemo(() => new Map(layout.placed.map(one => [one.node.id, one])), [layout]);
  const box = useMemo(() => ({ ...layout.box, minY: layout.box.minY + HEAD_Y - NODE_H }), [layout]);
  /* A node chosen stands in the middle across, with what it hangs from and what hangs from it either side. */
  const chosen = selected ? at.get(selected) : undefined;
  const centre = chosen ? chosen.x + NODE_W / 2 : null;
  const frame = useCallback((whole: boolean): CameraTarget | null => (size ? frameMap(size, box, whole, centre) : null), [size, box, centre]);

  useEffect(() => {
    const element = stage.current;
    if (!element) return undefined;
    const measure = (): void => setSize({ width: element.clientWidth, height: element.clientHeight });
    measure();
    const watch = new ResizeObserver(measure);
    watch.observe(element);
    return () => watch.disconnect();
  }, []);
  /* What is shown changed, or the stage did: framed again, readably. */
  useEffect(() => { const next = frame(false); if (next) setCamera(next); }, [frame]);
  /* Ctrl or Command with the wheel (and a trackpad's pinch) zooms about the pointer; the wheel alone scrolls the page. */
  useEffect(() => {
    const element = stage.current;
    if (!element || !size) return undefined;
    const wheel = (event: WheelEvent): void => {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      const rect = element.getBoundingClientRect();
      setCamera(now => zoomAround({ ...size, dpr: 1, ...now }, event.clientX - rect.left, event.clientY - rect.top, now.zoom * (event.deltaY < 0 ? WHEEL_STEP : 1 / WHEEL_STEP)));
    };
    element.addEventListener('wheel', wheel, { passive: false });
    return () => element.removeEventListener('wheel', wheel);
  }, [size]);

  const down = (event: ReactPointerEvent<SVGSVGElement>): void => {
    press.current = { x: event.clientX, y: event.clientY, panX: camera.panX, panY: camera.panY, moved: false };
  };
  const move = (event: ReactPointerEvent<SVGSVGElement>): void => {
    const held = press.current;
    if (!held) return;
    const dx = event.clientX - held.x, dy = event.clientY - held.y;
    if (!held.moved && Math.hypot(dx, dy) < DRAG_SLOP) return;
    if (!held.moved) { held.moved = true; setDragging(true); event.currentTarget.setPointerCapture(event.pointerId); }
    setCamera(now => ({ ...now, panX: held.panX + dx, panY: held.panY + dy }));
  };
  const up = (event: ReactPointerEvent<SVGSVGElement>): void => {
    const held = press.current;
    press.current = null;
    setDragging(false);
    if (held?.moved) return;
    const target = (event.target as Element).closest('[data-node]');
    const id = target?.getAttribute('data-node');
    if (id) onSelect(id);
  };
  const zoomBy = (factor: number): void => setCamera(now => zoomStep(now, factor));
  const width = size?.width ?? 0, height = size?.height ?? 0;
  const heads = columns.kinds.map(kind => ({ kind, placed: layout.placed.filter(one => one.node.kind === kind) })).filter(one => one.placed.length);
  return (
    <div className="ws-neural-stage" ref={stage} data-dragging={dragging ? 'true' : undefined}>
      <div className="ws-neural-tools" role="group" aria-label="Map view">
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label="Zoom in" disabled={camera.zoom >= ZOOM.max} onClick={() => zoomBy(ZOOM_STEP)}>+</button>
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-label="Zoom out" disabled={camera.zoom <= ZOOM.min} onClick={() => zoomBy(1 / ZOOM_STEP)}>−</button>
        <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => { const next = frame(true); if (next) setCamera(next); }}>Fit all</button>
      </div>
      {/* The map is drawn for the eye and the pointer; the list beside it holds the same nodes and relations for the keyboard and a screen reader. */}
      <svg className="ws-neural-svg" width={width} height={height} aria-hidden="true" focusable="false" onPointerDown={down} onPointerMove={move} onPointerUp={up}
        onPointerCancel={() => { press.current = null; setDragging(false); }}>
        <g className="ws-neural-camera" style={{ transform: `translate(${width / 2 + camera.panX}px, ${height / 2 + camera.panY}px) scale(${clamp(camera.zoom, ZOOM.min, ZOOM.max)})` }}>
          {heads.map(({ kind, placed }) => (
            <text key={kind} className="ws-neural-head" x={placed[0]?.x ?? 0} y={HEAD_Y}>
              {columns.label(kind, placed.length)} {placed.length}{layout.hidden[kind] ? ` + ${layout.hidden[kind]} in the list` : ''}
            </text>
          ))}
          {edges.map(edge => {
            const from = at.get(edge.source), to = at.get(edge.target);
            if (!from || !to) return null;
            const on = !lit || (lit.has(edge.source) && lit.has(edge.target));
            return <path key={edge.id} className="ws-neural-edge" data-basis={edge.basis} data-dim={on ? undefined : 'true'} d={curve(from, to)} />;
          })}
          {layout.placed.map(({ node, x, y }) => (
            <g key={node.id} className="ws-neural-node" data-node={node.id} data-tone={node.look.tone} data-selected={node.id === selected ? 'true' : undefined}
              data-dim={lit && !lit.has(node.id) ? 'true' : undefined} data-match={matches.has(node.id) ? 'true' : undefined} transform={`translate(${x} ${y})`}>
              <rect className="ws-neural-box" width={NODE_W} height={NODE_H} rx={8} />
              <rect className="ws-neural-tone" width={4} height={NODE_H - 16} x={8} y={8} rx={2} />
              <text className="ws-neural-label" x={20} y={18}>{short(node.label, LABEL_CHARS)}</text>
              <text className="ws-neural-sub" x={20} y={34}>{short(node.detail, LABEL_CHARS + 6)}</text>
            </g>
          ))}
        </g>
      </svg>
    </div>
  );
}

/* ---- The list: the same nodes, by kind, each a button that focuses it ------------------------------------------------- */

/* The most a kind's list shows at once; narrowing or focusing shows the rest. */
const LIST_ROWS = 200;

function NeuralList<K extends string, N extends Drawn<K>>({ columns, nodes, selected, onSelect }: {
  readonly columns: Columns<K>; readonly nodes: readonly N[]; readonly selected: string | null; readonly onSelect: (id: string) => void;
}): ReactElement {
  return (
    <div className="ws-neural-list">
      {columns.kinds.map(kind => {
        const members = nodes.filter(node => node.kind === kind);
        if (!members.length) return null;
        return (
          <section key={kind} className="ws-neural-group" aria-label={`${columns.label(kind, members.length)}, ${members.length}`}>
            <h3 className="ws-subtitle">{columns.label(kind, members.length)} <span className="ws-muted">{members.length}</span></h3>
            <ul className="ws-rows">
              {members.slice(0, LIST_ROWS).map(node => (
                <li key={node.id}>
                  <button type="button" className="ws-row-button ws-neural-row" data-tone={node.look.tone} aria-pressed={node.id === selected} onClick={() => onSelect(node.id)}>
                    <span className="ws-finding-line"><StatusMark look={node.look}>{node.label}</StatusMark></span>
                    <span className="ws-row-meta">{node.detail}{node.at ? <> · <When at={node.at} /></> : null}</span>
                  </button>
                </li>
              ))}
            </ul>
            {members.length > LIST_ROWS ? <p className="ws-text ws-muted">{members.length - LIST_ROWS} more: narrow the filters or focus a node to see them.</p> : null}
          </section>
        );
      })}
    </div>
  );
}

/* ---- The detail of the node in focus -------------------------------------------------------------------------- */

const BASIS_WORDS = Object.freeze({ observed: 'Observed', verified: 'Verified', inferred: 'Inferred' });
/* A record or a decision is told from its like by what it is about: "Repository added: granted · octo-owner/infra". */
const optionText = (node: WorkspaceNode): string => (node.kind === 'event' || node.kind === 'decision' ? `${node.label} · ${node.detail}` : node.label);
const OBSERVED_LOOK = Object.freeze({ tone: 'neutral', glyph: 'check' } as const);
const INFERRED_LOOK = Object.freeze({ tone: 'pending', glyph: 'ring' } as const);
const BASIS_LOOKS = Object.freeze({ observed: OBSERVED_LOOK, verified: Object.freeze({ tone: 'good', glyph: 'check' } as const), inferred: INFERRED_LOOK });

function NodeDetail({ graph, shown, node, toward, setToward, onSelect, onOpen, read, link }: {
  readonly graph: WorkspaceGraph; readonly shown: readonly WorkspaceNode[]; readonly node: WorkspaceNode; readonly toward: string | null;
  readonly setToward: (id: string | null) => void; readonly onSelect: (id: string) => void; readonly onOpen: (assetId: string) => void;
  readonly read: Loaded<Relationships> | null; readonly link: PageLinkOf;
}): ReactElement {
  const pathId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  /* A node chosen here replaces the button pressed, so focus goes to the heading of what it opened, not to the page. */
  const moved = useRef(false);
  useEffect(() => {
    if (moved.current) heading.current?.focus();
    moved.current = false;
  }, [node.id]);
  const go = (id: string): void => { moved.current = true; onSelect(id); };
  /*
   * Reading a repository's relationships, the button keeps focus (aria-disabled, not disabled, which would drop it); a
   * failure is announced beside it, and what is read takes the button's place, so focus goes to that.
   */
  const asked = useRef(false);
  const said = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (!asked.current || read?.kind !== 'ready') return;
    asked.current = false;
    said.current?.focus();
  }, [read]);
  const relations = relationsOf(graph.nodes, graph.edges, node.id);
  const path = toward ? pathBetween(graph.nodes, graph.edges, node.id, toward) : null;
  const byId = new Map(graph.nodes.map(one => [one.id, one]));
  return (
    <aside className="ws-neural-detail" aria-labelledby="wsNeuralNodeTitle">
      <p className="ws-caption">{kindLabel(node.kind)}</p>
      <h3 className="ws-section-title" id="wsNeuralNodeTitle" ref={heading} tabIndex={-1}>{node.label}</h3>
      <p className="ws-row-meta"><StatusMark look={node.look}>{node.detail}</StatusMark>{node.at ? <> · <When at={node.at} /></> : null}</p>
      {node.to ? <div className="ws-actions">{link(node.to, `Open the ${kindLabel(node.kind).toLowerCase()}`, `Open ${node.label}`)}</div> : null}
      {node.kind === 'repository' && node.assetId ? (
        <div className="ws-actions">
          {read?.kind === 'ready' ? (
            <p className="ws-text ws-muted" ref={said} tabIndex={-1}>How its records relate is shown, as read <When at={read.value.asOf} />.</p>
          ) : (
            <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={read?.kind === 'loading' || undefined}
              onClick={() => { if (read?.kind === 'loading') return; asked.current = true; onOpen(node.assetId as string); }}>
              {read?.kind === 'loading' ? 'Reading how its records relate…' : read?.kind === 'failed' ? 'Read it again' : 'Read how its records relate'}
            </button>
          )}
          {read?.kind === 'failed' ? <Callout tone="critical" alert><p className="ws-text">{read.said}</p></Callout> : null}
        </div>
      ) : null}
      {node.facts.length ? (
        <dl className="ws-facts">
          {node.facts.map(([label, value]) => <div className="ws-fact" key={label}><dt className="ws-fact-label">{label}</dt><dd className="ws-fact-value">{value}</dd></div>)}
        </dl>
      ) : null}
      <h4 className="ws-field-label">Relations ({relations.length})</h4>
      {relations.length ? (
        <ul className="ws-neural-relations">
          {relations.map(({ edge, other, outward }) => (
            <li key={edge.id}>
              <span className="ws-neural-relation">{outward ? `This ${edge.relation}` : `${kindLabel(other.kind)} that ${edge.relation} this`}:</span>{' '}
              <button type="button" className="ws-link-button" onClick={() => go(other.id)}>{other.label}</button>{' '}
              <StatusMark look={BASIS_LOOKS[edge.basis]}>{BASIS_WORDS[edge.basis]}</StatusMark>
              {edge.rule ? <span className="ws-row-meta"> {edge.rule}</span> : null}
            </li>
          ))}
        </ul>
      ) : <p className="ws-text ws-muted">Nothing read is joined to it.</p>}
      <div className="ws-field">
        <label className="ws-field-label" htmlFor={pathId}>How it is joined to</label>
        <select id={pathId} className="ws-select" value={toward ?? ''} onChange={event => setToward(event.target.value || null)}>
          <option value="">Choose a node</option>
          {NODE_KINDS.map(kind => {
            const members = shown.filter(one => one.kind === kind && one.id !== node.id);
            return members.length ? (
              <optgroup key={kind} label={kindLabel(kind, members.length)}>
                {members.slice(0, LIST_ROWS).map(one => <option key={one.id} value={one.id}>{optionText(one)}</option>)}
              </optgroup>
            ) : null;
          })}
        </select>
      </div>
      {toward && !path ? <p className="ws-text ws-muted">Nothing read joins them.</p> : null}
      {path ? (
        <ol className="ws-neural-path" aria-label={`Path in ${path.edges.length} ${path.edges.length === 1 ? 'step' : 'steps'}`}>
          {path.nodeIds.map((id, at) => {
            const step = path.edges[at - 1];
            const one = byId.get(id);
            const source = step ? byId.get(step.source) : undefined, target = step ? byId.get(step.target) : undefined;
            return (
              <li key={id}>
                {/* Each step said the way its relation reads, whichever way the path walks it: "Recorded event records the decision". */}
                {step && source && target ? (
                  <span className="ws-row-meta">{kindLabel(source.kind)} {step.relation} the {kindLabel(target.kind).toLowerCase()} ({BASIS_WORDS[step.basis].toLowerCase()})</span>
                ) : null}
                <button type="button" className="ws-link-button" onClick={() => go(id)}>{one ? `${kindLabel(one.kind)}: ${one.label}` : id}</button>
              </li>
            );
          })}
        </ol>
      ) : null}
      {node.ids.length ? (
        <details className="ws-ids">
          <summary>Identifiers</summary>
          <dl className="ws-facts">
            {node.ids.map(([label, value]) => (
              <div className="ws-fact" key={label}><dt className="ws-fact-label">{label}</dt>
                <dd className="ws-fact-value"><span className="ws-mono ws-id-full">{value}</span> <CopyText text={value} label={`Copy the ${label.toLowerCase()} id`} /></dd></div>
            ))}
          </dl>
        </details>
      ) : null}
    </aside>
  );
}

/* ---- The page ------------------------------------------------------------------------------------------------------ */

const ALL = 'all';
/* The list first where the map would leave no room to scroll past it: a narrow screen, or a short one (a phone held sideways). */
const LIST_FIRST = '(max-width: 719.98px), (max-height: 539.98px)';
type View = 'map' | 'list';


/* What one opened repository's read left out, said plainly: the parts cut at their bound, and the parts not recorded. */
function ReadNotes({ notes }: { readonly notes: readonly ReadNote[] }): ReactElement | null {
  const partial = notes.filter(note => note.cut.length || note.unknown.length);
  if (!partial.length) return null;
  return (
    <Callout tone="warning">
      {partial.map(note => (
        <div key={note.assetId} className="ws-text">
          <p className="ws-text"><b>{note.name}</b> is shown in part, as read <When at={note.asOf} />.</p>
          <ul className="ws-neural-relations">
            {note.cut.length ? <li>Partial: this holds {note.cut.map(boundText).join(', ')}; the read stops there.</li> : null}
            {note.unknown.map(one => <li key={`${one.part}:${one.reason}`}>Not known: {unknownText(one)}</li>)}
          </ul>
        </div>
      ))}
    </Callout>
  );
}

function CodeSecurityNeural({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const { overview, again } = useOverview(deps);
  /* Each repository opened, read once; a failed read is asked again only when the reader asks. */
  const [documents, setDocuments] = useState<ReadonlyMap<string, Loaded<Relationships>>>(new Map());
  const [filters, setFilters] = useState<GraphFilters>(NO_GRAPH_FILTERS);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const [toward, setToward] = useState<string | null>(null);
  const [view, setView] = useState<View>(() => (window.matchMedia(LIST_FIRST).matches ? 'list' : 'map'));
  const [said, setSaid] = useState('');
  const ids = { search: useId(), severity: useId(), repository: useId(), state: useId(), kinds: useId(), view: useId() };
  const graph = useMemo(() => buildWorkspaceGraph({
    overview: valueOf(overview),
    documents: new Map([...documents].flatMap(([assetId, read]) => (read.kind === 'ready' ? [[assetId, read.value] as const] : [])))
  }), [overview, documents]);
  const visible = useMemo(() => visibleGraph(graph, filters), [graph, filters]);
  const focus = useMemo(() => (selected ? focusOf(visible.nodes, visible.edges, selected) : null), [visible, selected]);
  const path = useMemo(() => (selected && toward ? pathBetween(graph.nodes, graph.edges, selected, toward) : null), [graph, selected, toward]);
  const lit = useMemo(() => (focus ? new Set([...focus.nodes, ...(path?.nodeIds ?? [])]) : null), [focus, path]);
  const shownNodes = useMemo(() => (lit ? visible.nodes.concat(graph.nodes.filter(one => lit.has(one.id) && !visible.nodes.includes(one))).filter(one => lit.has(one.id)) : visible.nodes), [visible, graph, lit]);
  const shownEdges = useMemo(() => {
    const held = new Set(shownNodes.map(one => one.id));
    return graph.edges.filter(edge => held.has(edge.source) && held.has(edge.target));
  }, [graph, shownNodes]);
  const matches = useMemo(() => searchNodes(shownNodes, query), [shownNodes, query]);

  /* A repository's relationships, read when it is first opened, or again after a read that failed. */
  const open = useCallback((assetId: string, force = false) => {
    const now = documents.get(assetId);
    if (now && (now.kind === 'loading' || !force)) return;
    setDocuments(held => new Map(held).set(assetId, { kind: 'loading' }));
    void (async () => {
      const read = loaded(await send('GET', relationshipsPath(assetId)), readRelationships, UNREAD_RELATIONSHIPS);
      setDocuments(held => new Map(held).set(assetId, read));
    })();
  }, [documents, send]);
  const choose = useCallback((id: string) => {
    const node = graph.nodes.find(one => one.id === id);
    setSelected(id);
    setToward(null);
    if (node) setSaid(`Focused on ${kindLabel(node.kind).toLowerCase()} ${node.label}.`);
    /* Opening a repository is the way from the overview to its detail. */
    if (node?.kind === 'repository' && node.assetId) open(node.assetId);
  }, [graph, open]);

  if (overview.kind === 'loading') return <Reading what="Reading how this workspace's records relate…" />;
  /* A read that failed is said with a way to ask again; what it would have held is not known, so nothing is called empty. */
  if (overview.kind === 'failed') return <Failed said={overview.said} retry={again} />;
  if (!graph.nodes.length) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsNeuralEmpty">
        <h2 className="ws-card-title" id="wsNeuralEmpty">Nothing to relate yet</h2>
        <p className="ws-text">The map draws what this workspace holds: its GitHub connection, the repositories it lists and, for each one opened, its commits, scans, findings, decisions, packages and the records of each. Connect GitHub to start.</p>
        <div className="ws-actions">{link('/workspace/management/integrations', 'Go to Integrations')}</div>
      </section>
    );
  }
  const node = selected ? graph.nodes.find(one => one.id === selected) ?? null : null;
  const set = <K extends keyof GraphFilters>(key: K, value: GraphFilters[K]): void => { setFilters(now => ({ ...now, [key]: value })); setSelected(null); setToward(null); };
  const count = (kind: NodeKind): number => visible.nodes.filter(one => one.kind === kind).length;
  const findings = graph.nodes.filter(one => one.kind === 'finding');
  const repositories = graph.nodes.filter(one => one.kind === 'repository').sort((a, b) => a.label.localeCompare(b.label));
  const states = [
    ...SCAN_STATES.map(state => ({ value: `scan:${state}`, label: `Scans: ${scanStateLabel(state).toLowerCase()}` })),
    ...DISPOSITIONS.map(state => ({ value: `finding:${state}`, label: `Findings: ${statusLabel(state).toLowerCase()}` }))
  ].map(one => ({ ...one, count: graph.nodes.filter(n => n.state === one.value).length })).filter(one => one.count > 0 || one.value === filters.state);
  const opened = graph.notes.length;
  /* The repository chosen in the filter, while its records are not here to show: being read, or not readable. The detail of one in focus says its own. */
  const chosen = node ? undefined : documents.get(filters.assetId);
  return (
    <section className="ws-card ws-neural" aria-labelledby="wsNeuralTitle">
      <div className="ws-block-head">
        <h2 className="ws-card-title" id="wsNeuralTitle">How this workspace connects</h2>
        <p className="ws-text ws-muted">
          {graph.nodes.length} records and {graph.edges.length} relations: the connections and repositories, and {opened ? `the ${opened === 1 ? 'repository' : `${opened} repositories`} opened, as the service relates them` : 'no repository opened yet'}.
          {' '}Choose a repository to read how its commits, scans, findings, packages and records relate. A solid line is recorded in the data, a thick one verified, a dashed one inferred by a rule it states.
        </p>
      </div>
      <ReadNotes notes={graph.notes} />
      <div className="ws-neural-controls" role="search" aria-label="Narrow the records">
        <div className="ws-field ws-field-grow">
          <label className="ws-field-label" htmlFor={ids.search}>Search</label>
          <input id={ids.search} className="ws-input" type="search" value={query} placeholder="A repository, finding, file or package" onChange={event => setQuery(event.target.value)} />
        </div>
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={ids.severity}>Severity</label>
          <select id={ids.severity} className="ws-select" value={filters.severity} onChange={event => set('severity', event.target.value as Severity | 'all')}>
            <option value={ALL}>Any</option>
            {SEVERITIES.map(severity => <option key={severity} value={severity}>{severityLabel(severity)} ({findings.filter(one => one.severity === severity).length})</option>)}
          </select>
        </div>
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={ids.repository}>Repository</label>
          <select id={ids.repository} className="ws-select" value={filters.assetId} onChange={event => {
            set('assetId', event.target.value);
            /* Choosing it asks again after a read that failed. */
            if (event.target.value !== ALL) open(event.target.value, documents.get(event.target.value)?.kind === 'failed');
          }}>
            <option value={ALL}>Any</option>
            {repositories.map(one => <option key={one.id} value={one.assetId ?? ''}>{one.label}</option>)}
          </select>
        </div>
        <div className="ws-field">
          <label className="ws-field-label" htmlFor={ids.state}>State</label>
          <select id={ids.state} className="ws-select" value={filters.state} onChange={event => set('state', event.target.value)}>
            <option value={ALL}>Any</option>
            {states.map(one => <option key={one.value} value={one.value}>{one.label} ({one.count})</option>)}
          </select>
        </div>
      </div>
      {chosen?.kind === 'loading' ? <Reading what="Reading how this repository's records relate…" /> : null}
      {chosen?.kind === 'failed' ? <Failed said={chosen.said} retry={() => open(filters.assetId, true)} /> : null}
      <div className="ws-neural-bar">
        <div className="ws-field">
          <span className="ws-field-label" id={ids.kinds}>Show</span>
          <div className="ws-toggles" role="group" aria-labelledby={ids.kinds}>
            {NODE_KINDS.map(kind => {
              const on = filters.kinds.has(kind);
              return (
                <button key={kind} type="button" className="ws-toggle" aria-pressed={on} onClick={() => {
                  const next = new Set(filters.kinds);
                  if (on) next.delete(kind); else next.add(kind);
                  set('kinds', next);
                }}>{kindLabel(kind, 2)} <b>{count(kind)}</b></button>
              );
            })}
          </div>
        </div>
        <div className="ws-field">
          <span className="ws-field-label" id={ids.view}>View</span>
          <div className="ws-toggles" role="group" aria-labelledby={ids.view}>
            {(['map', 'list'] as const).map(one => (
              <button key={one} type="button" className="ws-toggle" aria-pressed={view === one} onClick={() => setView(one)}>{one === 'map' ? 'Map' : 'List'}</button>
            ))}
          </div>
        </div>
      </div>
      {node ? (
        <div className="ws-neural-focus">
          <p className="ws-text">Showing what <b>{node.label}</b> is part of: {shownNodes.length} records.</p>
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => {
            setSelected(null);
            setToward(null);
            setSaid('Showing everything.');
            /* The button goes with what it undoes; the search is where a reader goes next. */
            document.getElementById(ids.search)?.focus();
          }}>Show everything</button>
        </div>
      ) : null}
      <p className="ws-row-meta" role="status">{searchSaid(query, matches.size)}</p>
      {/* Said to a screen reader; the focus is in view already, in the line above and in the detail. */}
      <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
      <div className="ws-neural-body" data-detail={node ? 'true' : 'false'}>
        {view === 'map'
          ? <NeuralMap columns={CODE_COLUMNS} nodes={shownNodes} edges={shownEdges} selected={selected} lit={path ? new Set(path.nodeIds) : null} matches={matches} onSelect={choose} />
          : <NeuralList columns={CODE_COLUMNS} nodes={query.trim() ? shownNodes.filter(one => matches.has(one.id)) : shownNodes} selected={selected} onSelect={choose} />}
        {node ? (
          <NodeDetail graph={graph} shown={visible.nodes} node={node} toward={toward} setToward={setToward} onSelect={choose} link={link}
            onOpen={assetId => open(assetId, true)} read={node.assetId && node.kind === 'repository' ? documents.get(node.assetId) ?? null : null} />
        ) : null}
      </div>
      <p className="ws-text ws-muted ws-neural-key">
        <span><span className="ws-neural-key-line" data-basis="observed" aria-hidden="true" /> Observed: a field of one record names the other.</span>
        <span><span className="ws-neural-key-line" data-basis="verified" aria-hidden="true" /> Verified: a verification record proves the link.</span>
        <span><span className="ws-neural-key-line" data-basis="inferred" aria-hidden="true" /> Inferred: joined by the rule shown with it.</span>
        {view === 'map' ? <span>Drag to move; Ctrl or Command with the wheel to zoom. The list holds the same records for the keyboard.</span> : null}
      </p>
    </section>
  );
}

/* ---- Security Assessments ------------------------------------------------------------------------------------------ */

const UNREAD_SITES = 'This workspace\'s sites could not be read, so none of them is shown.';

/* A node of the assessment in focus: what it is, its relations each leading to the node at the other end, and its site. */
function AssessmentDetail({ graph, node, onSelect, link }: {
  readonly graph: AssessmentGraph; readonly node: AssessmentNode; readonly onSelect: (id: string) => void; readonly link: PageLinkOf;
}): ReactElement {
  const titleId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  /* A node chosen here replaces the button pressed, so focus goes to the heading of what it opened. */
  const moved = useRef(false);
  useEffect(() => {
    if (moved.current) heading.current?.focus();
    moved.current = false;
  }, [node.id]);
  const relations = relationsOf(graph.nodes, graph.edges, node.id);
  return (
    <aside className="ws-neural-detail" aria-labelledby={titleId}>
      <p className="ws-caption">{assessmentKindLabel(node.kind)}</p>
      <h3 className="ws-section-title" id={titleId} ref={heading} tabIndex={-1}>{node.label}</h3>
      <p className="ws-row-meta"><StatusMark look={node.look}>{node.detail}</StatusMark>{node.at ? <> · <When at={node.at} /></> : null}</p>
      <div className="ws-actions">{link(node.to, 'Open in Domains & sites', `Open in Domains & sites: ${node.label}`)}</div>
      <dl className="ws-facts">
        {node.facts.map(([label, value]) => <div className="ws-fact" key={`${label}: ${value}`}><dt className="ws-fact-label">{label}</dt><dd className="ws-fact-value">{value}</dd></div>)}
      </dl>
      <h4 className="ws-field-label">Relations ({relations.length})</h4>
      {relations.length ? (
        <ul className="ws-neural-relations">
          {relations.map(({ edge, other, outward }) => (
            <li key={edge.id}>
              <span className="ws-neural-relation">{outward ? `This ${edge.relation}` : assessmentKindLabel(other.kind)}:</span>{' '}
              <button type="button" className="ws-link-button" onClick={() => { moved.current = true; onSelect(other.id); }}>{other.label}</button>{' '}
              <StatusMark look={OBSERVED_LOOK}>{BASIS_WORDS.observed}</StatusMark>
            </li>
          ))}
        </ul>
      ) : <p className="ws-text ws-muted">{node.pending ? 'Not linked: control of this name is not proven, so nothing about it is read.' : 'Nothing read is joined to it.'}</p>}
    </aside>
  );
}

function AssessmentNeural({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const [sites, setSites] = useState<Loaded<readonly Site[]>>({ kind: 'loading' });
  const [asked, setAsked] = useState(0);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const [view, setView] = useState<View>(() => (window.matchMedia(LIST_FIRST).matches ? 'list' : 'map'));
  const [said, setSaid] = useState('');
  const ids = { title: useId(), search: useId(), view: useId() };
  useEffect(() => {
    let live = true;
    void (async () => {
      const read = readAnswer(await send('GET', SITES_PATH), readSites, UNREAD_SITES);
      if (live) setSites(read);
    })();
    return () => { live = false; };
  }, [send, asked]);
  const graph = useMemo(() => buildAssessmentGraph(valueOf(sites) ?? []), [sites]);
  const lit = useMemo(() => (selected ? assessmentFocus(graph.edges, selected) : null), [graph, selected]);
  const shownNodes = useMemo(() => (lit ? graph.nodes.filter(one => lit.has(one.id)) : graph.nodes), [graph, lit]);
  const shownEdges = useMemo(() => (lit ? graph.edges.filter(edge => lit.has(edge.source) && lit.has(edge.target)) : graph.edges), [graph, lit]);
  const matches = useMemo(() => searchNodes(shownNodes, query), [shownNodes, query]);
  const choose = useCallback((id: string) => {
    const node = graph.nodes.find(one => one.id === id);
    setSelected(id);
    if (node) setSaid(`Focused on ${assessmentKindLabel(node.kind).toLowerCase()} ${node.label}.`);
  }, [graph]);

  if (sites.kind === 'loading') return <Reading what="Reading this workspace's sites…" />;
  if (sites.kind === 'failed') return <Failed said={sites.said} retry={() => { setSites({ kind: 'loading' }); setAsked(n => n + 1); }} />;
  if (!graph.nodes.length) {
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby={ids.title}>
        <h2 className="ws-card-title" id={ids.title}>No site to relate yet</h2>
        <p className="ws-text">This draws the sites this workspace registered, the checks read of each verified one and what they found. Register a site and prove you control it to start.</p>
        <div className="ws-actions">{link(SITES_PAGE, 'Go to Domains & sites')}</div>
      </section>
    );
  }
  const node = selected ? graph.nodes.find(one => one.id === selected) ?? null : null;
  const count = (kind: AssessmentNode['kind']): number => graph.nodes.filter(one => one.kind === kind).length;
  const pending = graph.nodes.filter(one => one.kind === 'site' && one.pending).length;
  const current = graph.nodes.filter(one => one.kind === 'check' && !one.old).length;
  return (
    <section className="ws-card ws-neural" aria-labelledby={ids.title}>
      <div className="ws-block-head">
        <h2 className="ws-card-title" id={ids.title}>How this workspace&apos;s sites are assessed</h2>
        <p className="ws-text ws-muted">
          {count('site')} {assessmentKindLabel('site', count('site')).toLowerCase()} ({pending} not proven), {count('check')} {assessmentKindLabel('check', count('check')).toLowerCase()}
          {' '}({current} current) and {count('finding')} {assessmentKindLabel('finding', count('finding')).toLowerCase()}. Each site proven leads to the checks read of it, and
          each check to what it found. A check is current while its last reading is what the site shows now; one that is not keeps what was last read, and says why. A site
          not proven is shown pending and joined to nothing, because no check is read for it.
        </p>
      </div>
      <div className="ws-neural-controls" role="search" aria-label="Narrow the records">
        <div className="ws-field ws-field-grow">
          <label className="ws-field-label" htmlFor={ids.search}>Search</label>
          <input id={ids.search} className="ws-input" type="search" value={query} placeholder="A site, check or finding" onChange={event => setQuery(event.target.value)} />
        </div>
      </div>
      <div className="ws-neural-bar">
        <div className="ws-field">
          <span className="ws-field-label" id={ids.view}>View</span>
          <div className="ws-toggles" role="group" aria-labelledby={ids.view}>
            {(['map', 'list'] as const).map(one => (
              <button key={one} type="button" className="ws-toggle" aria-pressed={view === one} onClick={() => setView(one)}>{one === 'map' ? 'Map' : 'List'}</button>
            ))}
          </div>
        </div>
      </div>
      {node ? (
        <div className="ws-neural-focus">
          <p className="ws-text">Showing what <b>{node.label}</b> is part of: {shownNodes.length} records.</p>
          <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" onClick={() => {
            setSelected(null);
            setSaid('Showing everything.');
            document.getElementById(ids.search)?.focus();
          }}>Show everything</button>
        </div>
      ) : null}
      <p className="ws-row-meta" role="status">{searchSaid(query, matches.size)}</p>
      <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
      <div className="ws-neural-body" data-detail={node ? 'true' : 'false'}>
        {view === 'map'
          ? <NeuralMap columns={ASSESSMENT_COLUMNS} nodes={shownNodes} edges={shownEdges} selected={selected} lit={null} matches={matches} onSelect={choose} />
          : <NeuralList columns={ASSESSMENT_COLUMNS} nodes={query.trim() ? shownNodes.filter(one => matches.has(one.id)) : shownNodes} selected={selected} onSelect={choose} />}
        {node ? <AssessmentDetail graph={graph} node={node} onSelect={choose} link={link} /> : null}
      </div>
      <p className="ws-text ws-muted ws-neural-key">
        <span><span className="ws-neural-key-line" data-basis="observed" aria-hidden="true" /> Observed: a record of the site names the other end.</span>
        {view === 'map' ? <span>Drag to move; Ctrl or Command with the wheel to zoom. The list holds the same records for the keyboard.</span> : null}
      </p>
    </section>
  );
}

/* ---- The page: one experience at a time ------------------------------------------------------------------------- */

const EXPERIENCES = Object.freeze([['code', 'Code Security'], ['assessments', 'Security Assessments']] as const);
type Experience = (typeof EXPERIENCES)[number][0];

/* Each experience stands on its own half of the workspace's assets: only what is served is offered, and nothing is asked of the other. */
export function NeuralPage({ deps, link, repositories, sites }: {
  readonly deps: PageDeps; readonly link: PageLinkOf; readonly repositories: boolean; readonly sites: boolean;
}): ReactElement {
  const [experience, setExperience] = useState<Experience>(repositories ? 'code' : 'assessments');
  const label = useId();
  if (!repositories || !sites) return experience === 'code' ? <CodeSecurityNeural deps={deps} link={link} /> : <AssessmentNeural deps={deps} link={link} />;
  return (
    <>
      <div className="ws-field">
        <span className="ws-field-label" id={label}>Experience</span>
        <div className="ws-toggles" role="group" aria-labelledby={label}>
          {EXPERIENCES.map(([one, words]) => (
            <button key={one} type="button" className="ws-toggle" aria-pressed={experience === one} onClick={() => setExperience(one)}>{words}</button>
          ))}
        </div>
      </div>
      {experience === 'code' ? <CodeSecurityNeural deps={deps} link={link} /> : <AssessmentNeural deps={deps} link={link} />}
    </>
  );
}
