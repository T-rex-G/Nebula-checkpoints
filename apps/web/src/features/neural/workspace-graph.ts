/*
 * Neural for a workspace (NX-6 section 7): how its connections, repositories, scans, findings, decisions and recorded
 * events relate, built in the browser from reads the workspace already makes -- the asset overview, the findings
 * answer with its per-asset assessment, each repository's scans when asked for, and the activity. No DOM here.
 *
 * Every node is a record one of those reads returned; nothing is drawn for decoration. Every edge says how it is
 * known:
 *
 *   observed  a field of the data names both ends: a repository's connection, a scan's repository, the scan a
 *             finding was published by, a finding's decision, the repository or scan an event is about;
 *   inferred  a stated rule joins two records no field joins: a finding decision and the record written when it was
 *             taken (same repository, same decision, within a second), and findings of the same rule in different
 *             repositories (the same weakness, not the same instance).
 *
 * An event about a scan is joined to the scan, which is joined to its repository; one about a repository alone, to
 * the repository. What a read left out -- findings past the service's cap, older records, scans of a repository not
 * asked for -- is said beside the graph, never filled in.
 */
import type { Look, Overview } from '../assets/assets-model.ts';
import { connectionLook, stateLabel as connectionStateLabel } from '../assets/assets-model.ts';
import type { Activity, ActivityEvent } from '../activity/activity-model.ts';
import { decisionLook, reasonLabel, stageLabel as activityStageLabel } from '../activity/activity-model.ts';
import type { Scan, ScanState, Severity } from '../code-security/scan-model.ts';
import { SEVERITIES, locationOf, scanLook, severityLabel, stateLabel as scanStateLabel } from '../code-security/scan-model.ts';
import type { AssetStanding, Standing, Tracked } from '../code-security/standing-model.ts';
import { assetCoverageWord, assetStanding, assetStatusLook, statusLabel, statusOf } from '../code-security/standing-model.ts';
import { FIT, ZOOM } from './graph-camera.ts';
import type { CameraTarget } from './graph-camera.ts';
import { shortestPath } from './graph-path.ts';
import { clamp } from './graph-scene.ts';
import type { GraphPath } from './graph-path.ts';

export const NODE_KINDS = Object.freeze(['connection', 'repository', 'scan', 'finding', 'decision', 'event'] as const);
export type NodeKind = (typeof NODE_KINDS)[number];
const KIND_WORDS: Readonly<Record<NodeKind, { readonly one: string; readonly many: string }>> = Object.freeze({
  connection: { one: 'Connection', many: 'Connections' }, repository: { one: 'Repository', many: 'Repositories' }, scan: { one: 'Scan', many: 'Scans' },
  finding: { one: 'Finding', many: 'Findings' }, decision: { one: 'Decision', many: 'Decisions' }, event: { one: 'Recorded event', many: 'Recorded events' }
});
export const kindLabel = (kind: NodeKind, count = 1): string => (count === 1 ? KIND_WORDS[kind].one : KIND_WORDS[kind].many);

export interface WorkspaceNode {
  readonly id: string;
  readonly kind: NodeKind;
  /* What the map and the list print: a name, a title or what happened, never an id. */
  readonly label: string;
  /* One line under it. */
  readonly detail: string;
  readonly look: Look;
  readonly severity: Severity | null;
  /* The state a filter narrows by, as kind:state ("scan:failed", "finding:open"); null for a kind no filter narrows. */
  readonly state: string | null;
  readonly assetId: string | null;
  /* When it happened, for order and for the reader. */
  readonly at: string | null;
  /* Its identifiers, for the detail's copy affordance only. */
  readonly ids: readonly (readonly [string, string])[];
  /* Where in the workspace it is open, if anywhere. */
  readonly to: string | null;
}

export type Basis = 'observed' | 'inferred';
export interface WorkspaceEdge {
  readonly id: string;
  readonly source: string;
  readonly target: string;
  /* The relation in words, read source to target. */
  readonly relation: string;
  readonly basis: Basis;
  /* For an inferred edge, the rule that joined its ends. */
  readonly rule: string | null;
}

export interface WorkspaceGraph {
  readonly nodes: readonly WorkspaceNode[];
  readonly edges: readonly WorkspaceEdge[];
  /* What the reads left out, so the graph is never read as all there is. */
  readonly limits: {
    readonly findingsTruncated: boolean; readonly assetsTruncated: boolean; readonly activityTruncated: boolean;
    /* Repositories whose scan list was read; the rest show their latest scan and latest result from the assessment. */
    readonly scansRead: number;
  };
}

export interface GraphReads {
  readonly overview: Overview | null;
  readonly standing: Standing | null;
  readonly activity: Activity | null;
  readonly scans: ReadonlyMap<string, readonly Scan[]>;
  readonly now: Date;
}

export const DECISION_RULE = 'A finding decision and the record written when it was taken: the same repository, the same decision, within a second.';
export const SAME_RULE = 'Findings of the same rule in different repositories: the same weakness, not the same instance.';
const SAME_MOMENT_MS = 1_000;

const repositoryId = (assetId: string): string => `repository:${assetId}`;
const scanId = (id: string): string => `scan:${id}`;
const findingId = (one: { readonly assetId: string; readonly findingId: string }): string => `finding:${one.assetId}/${one.findingId}`;
const decisionId = (one: Tracked): string => `decision:${one.assetId}/${one.findingId}`;
const enc = encodeURIComponent;
const NEUTRAL: Look = Object.freeze({ tone: 'neutral', glyph: 'dash' });
const SEVERITY_LOOKS: Readonly<Record<Severity, Look>> = Object.freeze({
  critical: { tone: 'critical', glyph: 'cross' }, serious: { tone: 'serious', glyph: 'alert' }, warning: { tone: 'warning', glyph: 'alert' }
});

/* A scan as both reads name one: the assessment's record and the scan list's entry share these. */
interface ScanFacts {
  readonly scanId: string; readonly assetId: string; readonly state: ScanState; readonly reason: string | null; readonly commit: string | null;
  readonly requestedAt: string; readonly finishedAt: string | null; readonly findingCount: number | null;
}

function scanNode(scan: ScanFacts, name: string): WorkspaceNode {
  const found = scan.findingCount === null ? '' : `, ${scan.findingCount} ${scan.findingCount === 1 ? 'finding' : 'findings'}`;
  return {
    id: scanId(scan.scanId), kind: 'scan', label: `${scanStateLabel(scan.state)} scan of ${name}`, detail: `${scanStateLabel(scan.state)}${found}`,
    look: scanLook(scan.state), severity: null, state: `scan:${scan.state}`, assetId: scan.assetId, at: scan.requestedAt,
    ids: [['Scan', scan.scanId], ...(scan.commit ? [['Commit', scan.commit] as const] : [])],
    to: `/workspace/security/code?asset=${enc(scan.assetId)}&scan=${enc(scan.scanId)}`
  };
}

function eventNode(event: ActivityEvent): WorkspaceNode {
  return {
    id: `event:${event.eventId}`, kind: 'event', label: `${activityStageLabel(event.stage)}: ${reasonLabel(event.reason)}`,
    detail: event.fullName ?? 'This workspace', look: decisionLook(event.decision), severity: null, state: null, assetId: event.assetId, at: event.at,
    ids: [['Record', event.eventId]], to: '/workspace/activity'
  };
}

/* The graph the reads hold. A read that failed (null) adds nothing, and takes nothing from the others. */
export function buildWorkspaceGraph(reads: GraphReads): WorkspaceGraph {
  const nodes = new Map<string, WorkspaceNode>();
  const edges = new Map<string, WorkspaceEdge>();
  const add = (node: WorkspaceNode): void => { if (!nodes.has(node.id)) nodes.set(node.id, node); };
  const join = (source: string, target: string, relation: string, basis: Basis = 'observed', rule: string | null = null): void => {
    const id = `${source}>${target}`;
    if (nodes.has(source) && nodes.has(target) && !edges.has(id)) edges.set(id, { id, source, target, relation, basis, rule });
  };
  const standings = new Map<string, AssetStanding>((reads.standing?.assets ?? []).map(asset => [asset.assetId, assetStanding(asset, reads.now)]));
  const names = new Map<string, string>();

  reads.overview?.connections.forEach(connection => add({
    id: `connection:${connection.connectionId}`, kind: 'connection', label: `GitHub: ${connection.accountLogin}`,
    detail: connectionStateLabel(connection.state), look: connectionLook(connection), severity: null, state: null, assetId: null, at: connection.verifiedAt,
    ids: [['Connection', connection.connectionId], ['Installation', String(connection.installationId)]], to: '/workspace/management/integrations'
  }));
  const repository = (assetId: string, fullName: string, selected: boolean): void => {
    names.set(assetId, fullName);
    const standing = standings.get(assetId);
    const chosen = selected ? 'Selected' : 'Not selected';
    add({
      id: repositoryId(assetId), kind: 'repository', label: fullName,
      detail: standing ? assetCoverageWord(standing.status) : chosen,
      look: standing ? assetStatusLook(standing.status) : NEUTRAL, severity: null, state: null, assetId, at: null,
      ids: [['Repository', assetId]], to: `/workspace/security/code?asset=${enc(assetId)}`
    });
  };
  reads.overview?.repositories.forEach(one => repository(one.assetId, one.fullName, one.selected));
  reads.standing?.assets.forEach(one => repository(one.assetId, one.fullName, one.selected));
  reads.overview?.repositories.forEach(one => join(`connection:${one.connectionId}`, repositoryId(one.assetId), 'lists'));

  const scan = (one: ScanFacts): void => {
    add(scanNode(one, names.get(one.assetId) ?? 'a repository'));
    join(repositoryId(one.assetId), scanId(one.scanId), 'was scanned by');
  };
  reads.standing?.assets.forEach(asset => [asset.latestSucceeded, asset.latestScan].forEach(record => {
    if (record) scan({ ...record, assetId: asset.assetId });
  }));
  reads.scans.forEach(list => list.forEach(scan));

  reads.standing?.tracked.forEach(one => {
    const status = statusOf(one);
    add({
      id: findingId(one), kind: 'finding', label: one.title, detail: `${severityLabel(one.severity)} · ${locationOf(one) ?? 'no file named'}`,
      look: SEVERITY_LOOKS[one.severity], severity: one.severity, state: `finding:${status}`, assetId: one.assetId, at: one.firstSeen,
      ids: [['Finding', one.findingId], ['Rule', one.ruleId], ['Scan', one.scanId], ['Commit', one.commit]],
      to: `/workspace/findings?status=all&finding=${enc(one.assetId)}%2F${enc(one.findingId)}`
    });
    join(scanId(one.scanId), findingId(one), 'found');
    if (!one.disposition) return;
    add({
      id: decisionId(one), kind: 'decision', label: `${statusLabel(one.disposition.state)}${one.disposition.lapsed ? ', lapsed' : ''}`,
      detail: one.disposition.reason || 'No reason given', look: NEUTRAL, severity: null, state: null, assetId: one.assetId, at: one.disposition.decidedAt,
      ids: [], to: `/workspace/findings?status=all&finding=${enc(one.assetId)}%2F${enc(one.findingId)}`
    });
    join(findingId(one), decisionId(one), 'was decided');
  });

  const events = reads.activity?.events ?? [];
  events.forEach(event => {
    add(eventNode(event));
    /* A scan an event names and no read listed is still a scan the plane recorded: known from its records. */
    if (event.scanId && event.assetId && !nodes.has(scanId(event.scanId))) {
      add({ ...scanNode({ scanId: event.scanId, assetId: event.assetId, state: 'queued', reason: null, commit: null, requestedAt: event.at, finishedAt: null, findingCount: null },
        names.get(event.assetId) ?? event.fullName ?? 'a repository'), label: `Scan of ${names.get(event.assetId) ?? event.fullName ?? 'a repository'}`,
      detail: 'Known from its records; not in the scans read', look: NEUTRAL, state: null });
      join(repositoryId(event.assetId), scanId(event.scanId), 'was scanned by');
    }
    if (event.scanId) join(`event:${event.eventId}`, scanId(event.scanId), 'is about');
    else if (event.assetId) join(`event:${event.eventId}`, repositoryId(event.assetId), 'is about');
  });

  /* Inferred: a decision and the record of it, by the rule stated. */
  reads.standing?.tracked.forEach(one => {
    if (!one.disposition) return;
    const decided = Date.parse(one.disposition.decidedAt);
    events.filter(event => event.stage === 'triage' && event.assetId === one.assetId && event.reason === one.disposition?.state
      && Math.abs(Date.parse(event.at) - decided) <= SAME_MOMENT_MS)
      .forEach(event => join(`event:${event.eventId}`, decisionId(one), 'records', 'inferred', DECISION_RULE));
  });
  /* Inferred: the same rule in another repository, as a chain, so n findings of a rule add at most n - 1 edges. */
  const byRule = new Map<string, Tracked[]>();
  reads.standing?.tracked.forEach(one => byRule.set(one.ruleId, [...(byRule.get(one.ruleId) ?? []), one]));
  byRule.forEach(group => {
    const firstOfEach = [...new Map(group.map(one => [one.assetId, one])).values()];
    firstOfEach.slice(1).forEach((one, at) => join(findingId(firstOfEach[at] as Tracked), findingId(one), 'has the same rule as', 'inferred', SAME_RULE));
  });

  return {
    nodes: [...nodes.values()], edges: [...edges.values()],
    limits: {
      findingsTruncated: reads.standing?.trackedTruncated ?? false, assetsTruncated: reads.standing?.assetsTruncated ?? false,
      activityTruncated: reads.activity?.truncated ?? false, scansRead: reads.scans.size
    }
  };
}

/* ---- Narrowing ------------------------------------------------------------------------------------------------ */

export interface GraphFilters {
  readonly kinds: ReadonlySet<NodeKind>;
  readonly severity: Severity | 'all';
  readonly assetId: string | 'all';
  /* A node state, kind:state; 'all' for none. */
  readonly state: string | 'all';
}
export const ALL_KINDS: ReadonlySet<NodeKind> = new Set(NODE_KINDS);
export const NO_GRAPH_FILTERS: GraphFilters = Object.freeze({ kinds: ALL_KINDS, severity: 'all', assetId: 'all', state: 'all' });

/* What a node hangs from: a finding from its scan, a decision from its finding, an event from what it is about. */
const PARENT_KINDS: Readonly<Record<NodeKind, readonly NodeKind[]>> = Object.freeze({
  connection: [], repository: [], scan: ['repository'], finding: ['scan'], decision: ['finding'], event: ['scan', 'repository']
});

/*
 * The graph the filters let through. A filter narrows the kind it is about -- a severity, findings; a state, scans or
 * findings -- and what hangs from a node it hides goes with it, so nothing is left joined to nothing it was about.
 * Connections and repositories stay as context, unless a repository is chosen.
 */
export function visibleGraph(graph: WorkspaceGraph, filters: GraphFilters): { readonly nodes: readonly WorkspaceNode[]; readonly edges: readonly WorkspaceEdge[] } {
  const byId = new Map(graph.nodes.map(node => [node.id, node]));
  const parents = new Map<string, string[]>();
  graph.edges.forEach(edge => {
    const source = byId.get(edge.source), target = byId.get(edge.target);
    if (edge.basis !== 'observed' || !source || !target) return;
    if (PARENT_KINDS[target.kind].includes(source.kind)) parents.set(target.id, [...(parents.get(target.id) ?? []), source.id]);
    if (PARENT_KINDS[source.kind].includes(target.kind)) parents.set(source.id, [...(parents.get(source.id) ?? []), target.id]);
  });
  const stateKind = filters.state === 'all' ? null : filters.state.split(':')[0];
  const own = (node: WorkspaceNode): boolean => {
    if (!filters.kinds.has(node.kind)) return false;
    if (filters.assetId !== 'all' && node.kind !== 'connection' && node.assetId !== filters.assetId) return false;
    if (filters.severity !== 'all' && node.kind === 'finding' && node.severity !== filters.severity) return false;
    if (filters.severity !== 'all' && node.kind === 'scan' && !graph.edges.some(edge => edge.source === node.id && byId.get(edge.target)?.severity === filters.severity)) return false;
    return !(stateKind === node.kind && node.state !== filters.state);
  };
  const memo = new Map<string, boolean>();
  const shown = (node: WorkspaceNode): boolean => {
    const known = memo.get(node.id);
    if (known !== undefined) return known;
    memo.set(node.id, false);
    const up = parents.get(node.id) ?? [];
    const result = own(node) && (!up.length || up.some(id => { const parent = byId.get(id); return parent ? shown(parent) || !filters.kinds.has(parent.kind) : false; }));
    memo.set(node.id, result);
    return result;
  };
  let nodes = graph.nodes.filter(shown);
  if (filters.assetId !== 'all') {
    const linked = new Set(graph.edges.filter(edge => edge.target === repositoryId(filters.assetId)).map(edge => edge.source));
    nodes = nodes.filter(node => node.kind !== 'connection' || linked.has(node.id));
  }
  const ids = new Set(nodes.map(node => node.id));
  return { nodes, edges: graph.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target)) };
}

/* The nodes whose words hold every word searched for, in any case. */
export function searchNodes(nodes: readonly WorkspaceNode[], query: string): ReadonlySet<string> {
  /* Words split on runs of white space: "sql  injection" is two words; "sql" is one.
     https://regex101.com/?flavor=javascript&regex=%5Cs%2B&testString=sql%20%20injection%0Asql */
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return new Set();
  return new Set(nodes.filter(node => words.every(word => `${node.label} ${node.detail}`.toLowerCase().includes(word))).map(node => node.id));
}

/* ---- Focus and paths -------------------------------------------------------------------------------------------- */

/* A kind's place from the connection down: what ranks lower is what a node hangs from. */
const rank = (kind: NodeKind): number => NODE_KINDS.indexOf(kind);
/* The other end of an edge from a node, or null when the edge does not touch it. */
const otherEnd = (edge: WorkspaceEdge, id: string): string | null => {
  if (edge.source === id) return edge.target;
  return edge.target === id ? edge.source : null;
};

/*
 * What a node is part of: what it hangs from, up to its connection; what hangs from it, down to its decisions and the
 * records about them; the records about the scans above it; and, one step away, what an inferred edge joins it to.
 * A finding focused shows its scan, repository, connection, decision, and the records of its scan and of its decision.
 */
export function focusOf(nodes: readonly WorkspaceNode[], edges: readonly WorkspaceEdge[], id: string): { readonly nodes: ReadonlySet<string>; readonly edges: ReadonlySet<string> } {
  const byId = new Map(nodes.map(node => [node.id, node]));
  const start = byId.get(id);
  if (!start) return { nodes: new Set(), edges: new Set() };
  const observed = edges.filter(edge => edge.basis === 'observed');
  /* Everything reached from a node by observed edges that only go up (or only down) the kinds; events are never above. */
  const walk = (from: string, up: boolean, seen: Set<string> = new Set([from])): Set<string> => {
    const at = byId.get(from);
    if (!at) return seen;
    observed.forEach(edge => {
      const other = otherEnd(edge, at.id);
      const node = other ? byId.get(other) : undefined;
      if (!node || seen.has(node.id) || (node.kind === 'event' && up)) return;
      if (up ? rank(node.kind) < rank(at.kind) : rank(node.kind) > rank(at.kind)) {
        seen.add(node.id);
        walk(node.id, up, seen);
      }
    });
    return seen;
  };
  const kept = new Set([...walk(id, true), ...walk(id, false)]);
  [...kept].filter(one => byId.get(one)?.kind === 'scan').forEach(scan => observed.forEach(edge => {
    if (edge.target === scan && byId.get(edge.source)?.kind === 'event') kept.add(edge.source);
  }));
  /* Inferred: whatever joins the node itself, and the records joined to anything kept (a decision's record). */
  edges.filter(edge => edge.basis === 'inferred').forEach(edge => {
    const touches = edge.source === id || edge.target === id;
    const record = (kept.has(edge.target) && byId.get(edge.source)?.kind === 'event') || (kept.has(edge.source) && byId.get(edge.target)?.kind === 'event');
    if (touches || record) { kept.add(edge.source); kept.add(edge.target); }
  });
  return { nodes: kept, edges: new Set(edges.filter(edge => kept.has(edge.source) && kept.has(edge.target)).map(edge => edge.id)) };
}

/* How two nodes are joined: the fewest relations, observed or inferred, each walked either way (graph-path.ts). */
export const pathBetween = (nodes: readonly WorkspaceNode[], edges: readonly WorkspaceEdge[], from: string, to: string): GraphPath<WorkspaceEdge> | null =>
  shortestPath(nodes, edges, from, to);

/* The relations of one node, each with the node at its other end, the way a reader would say them from this one. */
export function relationsOf(nodes: readonly WorkspaceNode[], edges: readonly WorkspaceEdge[], id: string): readonly { readonly edge: WorkspaceEdge; readonly other: WorkspaceNode; readonly outward: boolean }[] {
  const byId = new Map(nodes.map(node => [node.id, node]));
  return edges.flatMap(edge => {
    const outward = edge.source === id;
    const other = byId.get(outward ? edge.target : edge.source);
    return (outward || edge.target === id) && other ? [{ edge, other, outward }] : [];
  });
}

/* ---- Where each is drawn -------------------------------------------------------------------------------------- */

export const COLUMN_W = 280;
export const ROW_H = 60;
export const NODE_W = 232;
export const NODE_H = 44;
/* The most rows a column draws; the list holds every one. */
export const MAP_ROWS = 40;
/* Most severe first; a node with no severity after every one that has. */
const severityRank = (severity: Severity | null): number => (severity ? SEVERITIES.indexOf(severity) : SEVERITIES.length);

export interface Placed { readonly node: WorkspaceNode; readonly x: number; readonly y: number }
export interface Layout {
  readonly placed: readonly Placed[];
  /* Per kind, how many were not drawn because the column was full. */
  readonly hidden: Readonly<Partial<Record<NodeKind, number>>>;
  readonly box: { readonly minX: number; readonly minY: number; readonly maxX: number; readonly maxY: number };
}

/*
 * Columns, left to right as a reader follows a finding back: connection, repository, scan, finding, decision, then the
 * recorded events. Within a column, by repository name so a repository's things sit level with it, then the most
 * severe or newest first. Kinds with nothing to show take no column.
 */
export function layoutColumns(nodes: readonly WorkspaceNode[]): Layout {
  const names = new Map(nodes.filter(node => node.kind === 'repository').map(node => [node.assetId, node.label]));
  const repoOf = (node: WorkspaceNode): string => names.get(node.assetId) ?? '';
  const order = (a: WorkspaceNode, b: WorkspaceNode): number => repoOf(a).localeCompare(repoOf(b))
    || severityRank(a.severity) - severityRank(b.severity)
    || (b.at ?? '').localeCompare(a.at ?? '') || a.label.localeCompare(b.label);
  const placed: Placed[] = [];
  const hidden: Partial<Record<NodeKind, number>> = {};
  let column = 0;
  let rows = 0;
  NODE_KINDS.forEach(kind => {
    const members = nodes.filter(node => node.kind === kind).sort(order);
    if (!members.length) return;
    members.slice(0, MAP_ROWS).forEach((node, row) => placed.push({ node, x: column * COLUMN_W, y: row * ROW_H }));
    if (members.length > MAP_ROWS) hidden[kind] = members.length - MAP_ROWS;
    rows = Math.max(rows, Math.min(members.length, MAP_ROWS));
    column += 1;
  });
  return { placed, hidden, box: { minX: 0, minY: 0, maxX: Math.max(column - 1, 0) * COLUMN_W + NODE_W, maxY: Math.max(rows - 1, 0) * ROW_H + NODE_H } };
}

export interface Size { readonly width: number; readonly height: number }
/* What the map's tools cover at the stage's edges, in pixels. */
export const STAGE_INSETS = Object.freeze({ left: 24, right: 24, top: 56, bottom: 24 });
export interface Box { readonly minX: number; readonly minY: number; readonly maxX: number; readonly maxY: number }

/*
 * Where the camera goes to show a box of the map in the stage, clear of its tools. Whole: all of it, however small that
 * makes it. Otherwise no smaller than a node's words can be read, and what does not fit starts at the top left, where a
 * reader starts: the connection, then its repositories; or, given a world x to centre (a node chosen), across from it,
 * never past either edge of the box. What fits is centred.
 */
export function frameMap(size: Size, box: Box, whole: boolean, centre: number | null = null): CameraTarget {
  const roomW = Math.max(1, size.width - STAGE_INSETS.left - STAGE_INSETS.right);
  const roomH = Math.max(1, size.height - STAGE_INSETS.top - STAGE_INSETS.bottom);
  const fit = Math.min(roomW / Math.max(1, box.maxX - box.minX), roomH / Math.max(1, box.maxY - box.minY));
  const zoom = clamp(whole ? fit : Math.max(fit, FIT.readable), ZOOM.min, FIT.max);
  const spanW = (box.maxX - box.minX) * zoom, spanH = (box.maxY - box.minY) * zoom;
  const across = centre === null ? STAGE_INSETS.left : clamp(STAGE_INSETS.left + roomW / 2 - (centre - box.minX) * zoom, STAGE_INSETS.left + roomW - spanW, STAGE_INSETS.left);
  const left = spanW <= roomW ? STAGE_INSETS.left + (roomW - spanW) / 2 : across;
  const top = STAGE_INSETS.top + Math.max(0, (roomH - spanH) / 2);
  return { zoom, panX: left - size.width / 2 - box.minX * zoom, panY: top - size.height / 2 - box.minY * zoom };
}
