/*
 * Neural for a workspace (NX-6 section 7): how its connections, repositories, commits, scans, findings, decisions,
 * files, packages, advisories and recorded events relate. The hub -- each connection and the repositories it lists --
 * is the asset overview; the detail of a repository is the plane's relationship read of it (relationships-model.ts),
 * asked for when a reader opens that repository. Nothing is joined here that the plane did not join. No DOM here.
 *
 * Every node is a record one of those reads returned; nothing is drawn for decoration. Every edge says how it is
 * known, as the plane said it:
 *
 *   observed  a field of one record names the other;
 *   verified  a verification record proves the link (a repository listed by a connection whose access is verified);
 *   inferred  a stated rule joins two records no field joins, and the rule is shown with it.
 *
 * What a read left out -- a part cut at its bound, a part the store does not record, a repository not opened -- is
 * said beside the graph, never filled in.
 */
import type { Look, Overview } from '../assets/assets-model.ts';
import { CONNECTION_STATES, connectionLook, stateLabel as connectionStateLabel } from '../assets/assets-model.ts';
import type { Decision } from '../activity/activity-model.ts';
import { decisionLook, reasonLabel, stageLabel as activityStageLabel } from '../activity/activity-model.ts';
import type { ScanState, Severity } from '../code-security/scan-model.ts';
import { SCAN_STATES, SEVERITIES, scanLook, severityLabel, stateLabel as scanStateLabel } from '../code-security/scan-model.ts';
import { DISPOSITIONS, statusLabel } from '../code-security/standing-model.ts';
import { FIT, ZOOM } from './graph-camera.ts';
import type { CameraTarget } from './graph-camera.ts';
import { shortestPath } from './graph-path.ts';
import { clamp } from './graph-scene.ts';
import type { GraphPath } from './graph-path.ts';
import { relationWords } from './relationships-model.ts';
import type { Basis, Bound, Fact, RelationNode, Relationships, UnknownPart } from './relationships-model.ts';

export type { Basis } from './relationships-model.ts';

/* Left to right as a reader follows a finding back to its repository, then what hangs from a scan, then the records. */
export const NODE_KINDS = Object.freeze(['connection', 'repository', 'revision', 'scan', 'finding', 'decision', 'file', 'package', 'advisory', 'event'] as const);
export type NodeKind = (typeof NODE_KINDS)[number];
const KIND_WORDS: Readonly<Record<NodeKind, { readonly one: string; readonly many: string }>> = Object.freeze({
  connection: { one: 'Connection', many: 'Connections' }, repository: { one: 'Repository', many: 'Repositories' }, revision: { one: 'Commit', many: 'Commits' },
  scan: { one: 'Scan', many: 'Scans' }, finding: { one: 'Finding', many: 'Findings' }, decision: { one: 'Decision', many: 'Decisions' },
  file: { one: 'File', many: 'Files' }, package: { one: 'Package', many: 'Packages' }, advisory: { one: 'Advisory', many: 'Advisories' },
  event: { one: 'Recorded event', many: 'Recorded events' }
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
  /* What else its record says, in words, for the detail. */
  readonly facts: readonly (readonly [string, string])[];
  /* Where in the workspace it is open, if anywhere. */
  readonly to: string | null;
}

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

/* What one repository's read left out: the parts cut at their bound, and the parts the store does not record. */
export interface ReadNote {
  readonly assetId: string;
  readonly name: string;
  readonly asOf: string;
  readonly cut: readonly Bound[];
  readonly unknown: readonly UnknownPart[];
}

export interface WorkspaceGraph {
  readonly nodes: readonly WorkspaceNode[];
  readonly edges: readonly WorkspaceEdge[];
  /* One per repository opened, so the graph is never read as all there is. */
  readonly notes: readonly ReadNote[];
}

export interface GraphReads {
  readonly overview: Overview | null;
  /* Each opened repository's relationship read, by its asset id. */
  readonly documents: ReadonlyMap<string, Relationships>;
}

const enc = encodeURIComponent;
const NEUTRAL: Look = Object.freeze({ tone: 'neutral', glyph: 'dash' });
const GOOD: Look = Object.freeze({ tone: 'good', glyph: 'check' });
const ADVISED: Look = Object.freeze({ tone: 'warning', glyph: 'alert' });
const SEVERITY_LOOKS: Readonly<Record<Severity, Look>> = Object.freeze({
  critical: { tone: 'critical', glyph: 'cross' }, serious: { tone: 'serious', glyph: 'alert' }, warning: { tone: 'warning', glyph: 'alert' }
});
const repositoryId = (assetId: string): string => `repository:${assetId}`;
const oneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);
const findingPage = (assetId: string, findingId: string): string => `/workspace/findings?status=all&finding=${enc(assetId)}%2F${enc(findingId)}`;
/* The record's own key, after the kind and the scope the plane gave its id: "scan:5a1b" is 5a1b, "finding:asset/f-1" is f-1. */
const keyOf = (id: string): string => id.slice(Math.max(id.indexOf(':'), id.lastIndexOf('/')) + 1);

const FACT_LABELS: Readonly<Record<string, string>> = Object.freeze({
  provider: 'Provider', defaultBranch: 'Default branch', private: 'Private', presence: 'Listed by GitHub', authority: 'Access', reason: 'Reason',
  stage: 'Stage', failedStage: 'Stopped at', findingCount: 'Findings', attempts: 'Attempts', finishedAt: 'Finished', coverage: 'Coverage',
  ruleId: 'Rule', category: 'Category', verdict: 'Verdict', path: 'File', line: 'Line', disposition: 'Decision', expiresAt: 'Until', lapsed: 'Lapsed',
  ecosystem: 'Ecosystem', name: 'Name', version: 'Version', purl: 'Package URL', source: 'Known from', direct: 'Direct dependency',
  dev: 'Development only', manifest: 'Declared in', decision: 'Decision', actor: 'By'
});
/* Every fact in words, a flag as yes or no; one the page has no label for is said by its name. Ids are kept apart. */
const factWords = (facts: Readonly<Record<string, Fact>>): readonly (readonly [string, string])[] =>
  Object.entries(facts).filter(([name]) => name !== 'commit' && name !== 'purl')
    .map(([name, value]) => [Object.hasOwn(FACT_LABELS, name) ? FACT_LABELS[name] as string : name, value === true ? 'Yes' : value === false ? 'No' : String(value)] as const);

interface Context { readonly assetId: string; readonly name: string; readonly decided: ReadonlyMap<string, string> }

/* A record of a repository's read as the map and the list say it. */
function nodeOf(one: RelationNode, at: Context): WorkspaceNode {
  const text = (name: string): string | null => (typeof one.facts[name] === 'string' ? one.facts[name] as string : null);
  const base = { id: one.id, kind: one.kind, severity: one.severity, state: one.state, assetId: at.assetId, at: one.at, facts: factWords(one.facts), ids: [], to: null, look: NEUTRAL };
  const state = (one.state ?? '').slice(one.kind.length + 1);
  switch (one.kind) {
    case 'repository': {
      const verified = text('authority') === 'verified';
      return { ...base, label: one.label, detail: `${verified ? 'Verified access' : 'No verified access'}${text('presence') === 'removed' ? ' · No longer listed by GitHub' : ''}`,
        look: verified ? GOOD : NEUTRAL, ids: [['Repository', at.assetId]], to: `/workspace/security/code?asset=${enc(at.assetId)}` };
    }
    case 'connection':
      return { ...base, label: `GitHub: ${one.label}`, detail: oneOf(CONNECTION_STATES, state) ? connectionStateLabel(state) : state,
        ids: [['Connection', keyOf(one.id)]], to: '/workspace/management/integrations' };
    case 'revision':
      return { ...base, label: `Commit ${one.label.slice(0, 7)}`, detail: `A commit of ${at.name} its scans read`, ids: [['Commit', one.label]] };
    case 'scan': {
      const scanState: ScanState | null = oneOf(SCAN_STATES, state) ? state : null;
      const count = typeof one.facts.findingCount === 'number' ? `, ${one.facts.findingCount} ${one.facts.findingCount === 1 ? 'finding' : 'findings'}` : '';
      const said = scanState ? scanStateLabel(scanState) : state;
      return { ...base, label: `${said} scan of ${at.name}`, detail: `${said}${count}${text('coverage') === 'incomplete' ? ', read in part' : ''}`,
        look: scanState ? scanLook(scanState) : NEUTRAL, ids: [['Scan', keyOf(one.id)], ['Commit', one.label]],
        to: `/workspace/security/code?asset=${enc(at.assetId)}&scan=${enc(keyOf(one.id))}` };
    }
    case 'finding': {
      const path = text('path');
      const line = typeof one.facts.line === 'number' ? `:${one.facts.line}` : '';
      return { ...base, label: one.label, detail: `${one.severity ? severityLabel(one.severity) : 'No severity'} · ${path ? `${path}${line}` : 'no file named'}`,
        look: one.severity ? SEVERITY_LOOKS[one.severity] : NEUTRAL, ids: [['Finding', keyOf(one.id)], ['Rule', text('ruleId') ?? '']],
        to: findingPage(at.assetId, keyOf(one.id)) };
    }
    case 'decision': {
      const disposition = text('disposition');
      const finding = at.decided.get(one.id);
      return { ...base, label: `${oneOf(DISPOSITIONS, disposition) ? statusLabel(disposition) : one.label}${one.facts.lapsed === true ? ', lapsed' : ''}`,
        detail: text('reason') ?? 'No reason given', to: finding ? findingPage(at.assetId, keyOf(finding)) : null };
    }
    case 'file':
      return { ...base, label: one.label, detail: `A file of ${at.name} a finding names` };
    case 'package': {
      const kind = `${one.facts.direct === true ? 'direct' : 'indirect'}${one.facts.dev === true ? ', development only' : ''}`;
      return { ...base, label: one.label, detail: `${text('ecosystem') ?? 'Package'} · ${kind}`, ids: text('purl') ? [['Package URL', text('purl') as string]] : [],
        to: '/workspace/security/code/dependencies' };
    }
    case 'advisory':
      return { ...base, label: one.label, detail: 'An advisory recorded for its latest succeeded scan', look: ADVISED, ids: [['Advisory', one.label]],
        to: '/workspace/security/code/dependencies' };
    case 'event': {
      const decision = text('decision');
      return { ...base, label: `${activityStageLabel(text('stage') ?? '')}: ${reasonLabel(text('reason') ?? '')}`, detail: at.name,
        look: oneOf<Decision>(['allow', 'deny', 'record'], decision) ? decisionLook(decision) : NEUTRAL, ids: [['Record', keyOf(one.id)]], to: '/workspace/activity' };
    }
    default:
      return { ...base, label: one.label, detail: '' };
  }
}

/* The graph the reads hold. A read that failed (null, or absent) adds nothing, and takes nothing from the others. */
export function buildWorkspaceGraph(reads: GraphReads): WorkspaceGraph {
  const nodes = new Map<string, WorkspaceNode>();
  const edges = new Map<string, WorkspaceEdge>();
  /* Keyed by its ends, so the plane's word on a relation the overview also names (verified, say) replaces the overview's. */
  const join = (edge: WorkspaceEdge): void => { if (nodes.has(edge.source) && nodes.has(edge.target)) edges.set(`${edge.source}>${edge.target}`, edge); };
  const names = new Map<string, string>();

  reads.overview?.connections.forEach(connection => nodes.set(`connection:${connection.connectionId}`, {
    id: `connection:${connection.connectionId}`, kind: 'connection', label: `GitHub: ${connection.accountLogin}`,
    detail: connectionStateLabel(connection.state), look: connectionLook(connection), severity: null, state: null, assetId: null, at: connection.verifiedAt,
    ids: [['Connection', connection.connectionId], ['Installation', String(connection.installationId)]], facts: [], to: '/workspace/management/integrations'
  }));
  reads.overview?.repositories.forEach(one => {
    names.set(one.assetId, one.fullName);
    nodes.set(repositoryId(one.assetId), {
      id: repositoryId(one.assetId), kind: 'repository', label: one.fullName, detail: one.selected ? 'Selected' : 'Not selected', look: NEUTRAL,
      severity: null, state: null, assetId: one.assetId, at: null, ids: [['Repository', one.assetId]], facts: [], to: `/workspace/security/code?asset=${enc(one.assetId)}`
    });
    join({ id: `lists:connection:${one.connectionId}>${repositoryId(one.assetId)}`, source: `connection:${one.connectionId}`, target: repositoryId(one.assetId),
      relation: relationWords('lists'), basis: 'observed', rule: null });
  });

  const notes: ReadNote[] = [];
  reads.documents.forEach(document => {
    const name = names.get(document.assetId) ?? document.nodes.find(one => one.kind === 'repository')?.label ?? 'a repository';
    const decided = new Map(document.edges.filter(edge => edge.relation === 'decided').map(edge => [edge.target, edge.source]));
    document.nodes.forEach(one => {
      /* The overview's connection says whether its proof is fresh; the read's says only its state. */
      if (one.kind === 'connection' && nodes.has(one.id)) return;
      nodes.set(one.id, nodeOf(one, { assetId: document.assetId, name, decided }));
    });
    document.edges.forEach(one => join({ id: one.id, source: one.source, target: one.target, relation: relationWords(one.relation), basis: one.basis, rule: one.rule }));
    notes.push({ assetId: document.assetId, name, asOf: document.asOf, cut: document.limits.filter(one => one.truncated), unknown: document.unknown });
  });

  return { nodes: [...nodes.values()], edges: [...edges.values()], notes };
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
  connection: [], repository: [], revision: ['scan'], scan: ['repository'], finding: ['scan'], decision: ['finding'], file: ['finding'],
  package: ['scan'], advisory: ['package', 'finding'], event: ['finding', 'scan', 'repository']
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
    /* Recorded (observed or verified) edges only: an inferred one never makes a node hang from another. */
    if (edge.basis === 'inferred' || !source || !target) return;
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

/* The nodes whose words hold every word searched for, in any case. Any experience's nodes: only their words are read. */
export function searchNodes(nodes: readonly { readonly id: string; readonly label: string; readonly detail: string }[], query: string): ReadonlySet<string> {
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
  const observed = edges.filter(edge => edge.basis !== 'inferred');
  /* Everything reached from a node by recorded edges that only go up (or only down) the kinds; events are never above. */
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
  /* A scan kept brings the records about it and the commit it read, which stands left of it. */
  [...kept].filter(one => byId.get(one)?.kind === 'scan').forEach(scan => observed.forEach(edge => {
    if (edge.target === scan && byId.get(edge.source)?.kind === 'event') kept.add(edge.source);
    if (edge.source === scan && byId.get(edge.target)?.kind === 'revision') kept.add(edge.target);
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
export function relationsOf<N extends { readonly id: string }>(nodes: readonly N[], edges: readonly WorkspaceEdge[], id: string): readonly { readonly edge: WorkspaceEdge; readonly other: N; readonly outward: boolean }[] {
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

/* What the columns read of a node, whichever experience it is from (this one's, or assessment-graph.ts's). */
export interface Columned {
  readonly kind: string; readonly label: string; readonly assetId: string | null; readonly at: string | null; readonly severity: string | null;
}
/* One experience's columns: its kinds left to right and their words, the kind whose name groups the others, and its severities, most severe first. */
export interface Columns<K extends string> {
  readonly kinds: readonly K[]; readonly label: (kind: K, count?: number) => string; readonly hub: K; readonly severities: readonly string[];
}
export const CODE_COLUMNS: Columns<NodeKind> = Object.freeze({ kinds: NODE_KINDS, label: kindLabel, hub: 'repository', severities: SEVERITIES });

export interface Placed<N = WorkspaceNode> { readonly node: N; readonly x: number; readonly y: number }
export interface Layout<N = WorkspaceNode> {
  readonly placed: readonly Placed<N>[];
  /* Per kind, how many were not drawn because the column was full. */
  readonly hidden: Readonly<Partial<Record<string, number>>>;
  readonly box: { readonly minX: number; readonly minY: number; readonly maxX: number; readonly maxY: number };
}

/*
 * Columns, left to right as a reader follows a finding back: connection, repository, scan, finding, decision, then the
 * recorded events. Within a column, by repository name so a repository's things sit level with it, then the most
 * severe or newest first. Kinds with nothing to show take no column. Another experience names its own columns.
 */
export function layoutColumns<N extends Columned>(nodes: readonly N[], columns: Omit<Columns<string>, 'label'> = CODE_COLUMNS): Layout<N> {
  const names = new Map(nodes.filter(node => node.kind === columns.hub).map(node => [node.assetId, node.label]));
  const repoOf = (node: N): string => names.get(node.assetId) ?? '';
  /* Most severe first; a node with no severity after every one that has. */
  const severityRank = (severity: string | null): number => (severity ? columns.severities.indexOf(severity) : columns.severities.length);
  const order = (a: N, b: N): number => repoOf(a).localeCompare(repoOf(b))
    || severityRank(a.severity) - severityRank(b.severity)
    || (b.at ?? '').localeCompare(a.at ?? '') || a.label.localeCompare(b.label);
  const placed: Placed<N>[] = [];
  const hidden: Partial<Record<string, number>> = {};
  let column = 0;
  let rows = 0;
  columns.kinds.forEach(kind => {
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
