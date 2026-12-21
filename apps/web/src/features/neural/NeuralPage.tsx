/*
 * Workspace -> Neural: how this workspace's connections, repositories, scans, findings, decisions and recorded events
 * relate, as workspace-graph.ts builds them from the reads the workspace already makes.
 *
 * Two views of the same nodes and relations: a map, to see the shape, panned by dragging, zoomed with its buttons or
 * Ctrl and the wheel, and fitted to what is shown (graph-camera.ts's framing); and a list, grouped by kind, which is
 * the way through by keyboard and screen reader. Choosing a node in either focuses it: both then show only what it is
 * part of, the detail beside them says each relation (observed, or inferred by its stated rule) and leads to the
 * node at its other end, and a second node chosen there shows the path between them. A solid line is observed, a
 * dashed one inferred. The camera moves smoothly only for a reader who allows motion.
 */
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent, ReactElement } from 'react';

import { OVERVIEW_PATH, readOverview } from '../assets/assets-model.ts';
import type { Overview } from '../assets/assets-model.ts';
import { Callout, Failed, Reading, StatusMark, When, loaded, useSend } from '../assets/AssetPages.tsx';
import type { Loaded, PageDeps, PageLinkOf } from '../assets/AssetPages.tsx';
import { ACTIVITY_PATH, readActivity } from '../activity/activity-model.ts';
import type { Activity } from '../activity/activity-model.ts';
import { SCAN_STATES, SEVERITIES, readScans, scansPath, severityLabel, stateLabel as scanStateLabel } from '../code-security/scan-model.ts';
import type { Scan, Severity } from '../code-security/scan-model.ts';
import { DISPOSITIONS, findingsPath, readCurrentStanding, statusLabel } from '../code-security/standing-model.ts';
import type { Standing } from '../code-security/standing-model.ts';
import { CopyText } from '../code-security/FindingsPage.tsx';
import { ZOOM, zoomAround, zoomStep } from './graph-camera.ts';
import type { CameraTarget } from './graph-camera.ts';
import { short } from './graph-model.ts';
import { clamp } from './graph-scene.ts';
import {
  NODE_H, NODE_KINDS, NODE_W, NO_GRAPH_FILTERS, buildWorkspaceGraph, focusOf, frameMap, kindLabel, layoutColumns, pathBetween, relationsOf, searchNodes, visibleGraph
} from './workspace-graph.ts';
import type { GraphFilters, NodeKind, Size, WorkspaceEdge, WorkspaceGraph, WorkspaceNode } from './workspace-graph.ts';

const UNREAD = Object.freeze({
  overview: 'The repositories and connections could not be read, so none of them is shown.',
  findings: 'The findings and the assessment could not be read, so no scan result, finding or decision is shown.',
  activity: 'The activity could not be read, so no recorded event is shown.'
});

interface Reads {
  readonly overview: Loaded<Overview>;
  readonly standing: Loaded<Standing>;
  readonly activity: Loaded<Activity>;
}

/* The three reads, each on its own: one that fails takes nothing from the others. `again` asks all three again. */
function useReads(deps: PageDeps): Reads & { readonly again: () => void } {
  const send = useSend(deps);
  const [reads, setReads] = useState<Reads>({ overview: { kind: 'loading' }, standing: { kind: 'loading' }, activity: { kind: 'loading' } });
  const [asked, setAsked] = useState(0);
  const again = useCallback(() => setAsked(n => n + 1), []);
  useEffect(() => {
    let live = true;
    void (async () => {
      const [overview, standing, activity] = await Promise.all([send('GET', OVERVIEW_PATH), send('GET', findingsPath()), send('GET', ACTIVITY_PATH)]);
      if (!live) return;
      setReads({
        overview: loaded(overview, readOverview, UNREAD.overview), standing: loaded(standing, readCurrentStanding, UNREAD.findings),
        activity: loaded(activity, readActivity, UNREAD.activity)
      });
    })();
    return () => { live = false; };
  }, [send, asked]);
  return { ...reads, again };
}

const valueOf = <T,>(read: Loaded<T>): T | null => (read.kind === 'ready' ? read.value : null);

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

function NeuralMap({ nodes, edges, selected, lit, matches, onSelect }: {
  readonly nodes: readonly WorkspaceNode[]; readonly edges: readonly WorkspaceEdge[]; readonly selected: string | null;
  readonly lit: ReadonlySet<string> | null; readonly matches: ReadonlySet<string>; readonly onSelect: (id: string) => void;
}): ReactElement {
  const stage = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<Size | null>(null);
  const [camera, setCamera] = useState<CameraTarget>({ zoom: 1, panX: 0, panY: 0 });
  const [dragging, setDragging] = useState(false);
  const press = useRef<{ readonly x: number; readonly y: number; readonly panX: number; readonly panY: number; moved: boolean } | null>(null);
  const layout = useMemo(() => layoutColumns(nodes), [nodes]);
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
  const columns = NODE_KINDS.map(kind => ({ kind, placed: layout.placed.filter(one => one.node.kind === kind) })).filter(one => one.placed.length);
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
          {columns.map(({ kind, placed }) => (
            <text key={kind} className="ws-neural-head" x={placed[0]?.x ?? 0} y={HEAD_Y}>
              {kindLabel(kind, placed.length)} {placed.length}{layout.hidden[kind] ? ` + ${layout.hidden[kind]} in the list` : ''}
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

function NeuralList({ nodes, selected, onSelect }: { readonly nodes: readonly WorkspaceNode[]; readonly selected: string | null; readonly onSelect: (id: string) => void }): ReactElement {
  return (
    <div className="ws-neural-list">
      {NODE_KINDS.map(kind => {
        const members = nodes.filter(node => node.kind === kind);
        if (!members.length) return null;
        return (
          <section key={kind} className="ws-neural-group" aria-label={`${kindLabel(kind, members.length)}, ${members.length}`}>
            <h3 className="ws-subtitle">{kindLabel(kind, members.length)} <span className="ws-muted">{members.length}</span></h3>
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

const BASIS_WORDS = Object.freeze({ observed: 'Observed', inferred: 'Inferred' });
/* A record or a decision is told from its like by what it is about: "Repository added: granted · octo-owner/infra". */
const optionText = (node: WorkspaceNode): string => (node.kind === 'event' || node.kind === 'decision' ? `${node.label} · ${node.detail}` : node.label);
const OBSERVED_LOOK = Object.freeze({ tone: 'neutral', glyph: 'check' } as const);
const INFERRED_LOOK = Object.freeze({ tone: 'pending', glyph: 'ring' } as const);

function NodeDetail({ graph, shown, node, toward, setToward, onSelect, onReadScans, scansRead, link }: {
  readonly graph: WorkspaceGraph; readonly shown: readonly WorkspaceNode[]; readonly node: WorkspaceNode; readonly toward: string | null;
  readonly setToward: (id: string | null) => void; readonly onSelect: (id: string) => void; readonly onReadScans: (assetId: string) => void;
  readonly scansRead: Loaded<readonly Scan[]> | null; readonly link: PageLinkOf;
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
   * Reading its scans, the button keeps focus (aria-disabled, not disabled, which would drop it); a failure is announced
   * beside it, and what is read takes the button's place, so focus goes to that.
   */
  const scansAsked = useRef(false);
  const scansSaid = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (!scansAsked.current || scansRead?.kind !== 'ready') return;
    scansAsked.current = false;
    scansSaid.current?.focus();
  }, [scansRead]);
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
          {scansRead?.kind === 'ready' ? (
            <p className="ws-text ws-muted" ref={scansSaid} tabIndex={-1}>{scansRead.value.length} {scansRead.value.length === 1 ? 'scan' : 'scans'} read, newest first, at most 50.</p>
          ) : (
            <button type="button" className="ws-btn ws-btn-secondary ws-btn-small" aria-disabled={scansRead?.kind === 'loading' || undefined}
              onClick={() => { if (scansRead?.kind === 'loading') return; scansAsked.current = true; onReadScans(node.assetId as string); }}>
              {scansRead?.kind === 'loading' ? 'Reading its scans…' : 'Read every scan of it'}
            </button>
          )}
          {scansRead?.kind === 'failed' ? <Callout tone="critical" alert><p className="ws-text">{scansRead.said}</p></Callout> : null}
        </div>
      ) : null}
      <h4 className="ws-field-label">Relations ({relations.length})</h4>
      {relations.length ? (
        <ul className="ws-neural-relations">
          {relations.map(({ edge, other, outward }) => (
            <li key={edge.id}>
              <span className="ws-neural-relation">{outward ? `This ${edge.relation}` : `${kindLabel(other.kind)} that ${edge.relation} this`}:</span>{' '}
              <button type="button" className="ws-link-button" onClick={() => go(other.id)}>{other.label}</button>{' '}
              <StatusMark look={edge.basis === 'observed' ? OBSERVED_LOOK : INFERRED_LOOK}>{BASIS_WORDS[edge.basis]}</StatusMark>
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

export function NeuralPage({ deps, link }: { readonly deps: PageDeps; readonly link: PageLinkOf }): ReactElement {
  const send = useSend(deps);
  const reads = useReads(deps);
  const [scans, setScans] = useState<ReadonlyMap<string, Loaded<readonly Scan[]>>>(new Map());
  const [filters, setFilters] = useState<GraphFilters>(NO_GRAPH_FILTERS);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const [toward, setToward] = useState<string | null>(null);
  const [view, setView] = useState<View>(() => (window.matchMedia(LIST_FIRST).matches ? 'list' : 'map'));
  const [said, setSaid] = useState('');
  const ids = { search: useId(), severity: useId(), repository: useId(), state: useId(), kinds: useId(), view: useId() };
  const now = useMemo(() => new Date(), []);
  const graph = useMemo(() => buildWorkspaceGraph({
    overview: valueOf(reads.overview), standing: valueOf(reads.standing), activity: valueOf(reads.activity), now,
    scans: new Map([...scans].flatMap(([assetId, read]) => (read.kind === 'ready' ? [[assetId, read.value] as const] : [])))
  }), [reads, scans, now]);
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

  const choose = useCallback((id: string) => {
    const node = graph.nodes.find(one => one.id === id);
    setSelected(id);
    setToward(null);
    if (node) setSaid(`Focused on ${kindLabel(node.kind).toLowerCase()} ${node.label}.`);
  }, [graph]);
  const readScansOf = (assetId: string): void => {
    setScans(now => new Map(now).set(assetId, { kind: 'loading' }));
    void (async () => {
      const read = loaded(await send('GET', scansPath(assetId)), readScans, 'Its scans could not be read.');
      setScans(now => new Map(now).set(assetId, read));
    })();
  };

  if (reads.overview.kind === 'loading' || reads.standing.kind === 'loading' || reads.activity.kind === 'loading') return <Reading what="Reading how this workspace's records relate…" />;
  const failed = (['overview', 'standing', 'activity'] as const).flatMap(key => { const read = reads[key]; return read.kind === 'failed' ? [read.said] : []; });
  /* A read that failed is said with a way to ask again; what it would have held is not known, so nothing is called empty. */
  const failure = failed.length ? <Failed said={failed.join(' ')} retry={reads.again} /> : null;
  if (!graph.nodes.length) {
    if (failure) return failure;
    return (
      <section className="ws-card ws-card-quiet" aria-labelledby="wsNeuralEmpty">
        <h2 className="ws-card-title" id="wsNeuralEmpty">Nothing to relate yet</h2>
        <p className="ws-text">The map draws what this workspace holds: its GitHub connection, the repositories it lists, their scans, findings, decisions and the records of each. Connect GitHub to start.</p>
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
  const limits = [
    graph.limits.findingsTruncated ? 'the first 5,000 findings' : null, graph.limits.activityTruncated ? 'the newest 200 recorded events' : null,
    graph.limits.assetsTruncated ? 'the first 1,000 repositories assessed' : null
  ].filter(Boolean);
  return (
    <section className="ws-card ws-neural" aria-labelledby="wsNeuralTitle">
      <div className="ws-block-head">
        <h2 className="ws-card-title" id="wsNeuralTitle">How this workspace connects</h2>
        <p className="ws-text ws-muted">
          {graph.nodes.length} records and {graph.edges.length} relations, from the repositories, the findings and the activity read now. A solid line is observed in the data; a dashed one is inferred by a rule it states.
          {limits.length ? ` This holds ${limits.join(', ')}: the reads stop there.` : ''}
        </p>
      </div>
      {failure}
      <div className="ws-neural-controls" role="search" aria-label="Narrow the records">
        <div className="ws-field ws-field-grow">
          <label className="ws-field-label" htmlFor={ids.search}>Search</label>
          <input id={ids.search} className="ws-input" type="search" value={query} placeholder="A repository, finding title or what happened" onChange={event => setQuery(event.target.value)} />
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
          <select id={ids.repository} className="ws-select" value={filters.assetId} onChange={event => set('assetId', event.target.value)}>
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
      <p className="ws-row-meta" role="status">{query.trim() ? `${matches.size} ${matches.size === 1 ? 'record matches' : 'records match'} the search.` : ''}</p>
      {/* Said to a screen reader; the focus is in view already, in the line above and in the detail. */}
      <div className="ws-sr" role="status" aria-live="polite" aria-atomic="true">{said}</div>
      <div className="ws-neural-body" data-detail={node ? 'true' : 'false'}>
        {view === 'map'
          ? <NeuralMap nodes={shownNodes} edges={shownEdges} selected={selected} lit={path ? new Set(path.nodeIds) : null} matches={matches} onSelect={choose} />
          : <NeuralList nodes={query.trim() ? shownNodes.filter(one => matches.has(one.id)) : shownNodes} selected={selected} onSelect={choose} />}
        {node ? (
          <NodeDetail graph={graph} shown={visible.nodes} node={node} toward={toward} setToward={setToward} onSelect={choose} link={link}
            onReadScans={readScansOf} scansRead={node.assetId && node.kind === 'repository' ? scans.get(node.assetId) ?? null : null} />
        ) : null}
      </div>
      <p className="ws-text ws-muted ws-neural-key">
        <span><span className="ws-neural-key-line" data-basis="observed" aria-hidden="true" /> Observed: a field of the data names both ends.</span>
        <span><span className="ws-neural-key-line" data-basis="inferred" aria-hidden="true" /> Inferred: joined by the rule shown with it.</span>
        {view === 'map' ? <span>Drag to move; Ctrl or Command with the wheel to zoom. The list holds the same records for the keyboard.</span> : null}
      </p>
    </section>
  );
}
