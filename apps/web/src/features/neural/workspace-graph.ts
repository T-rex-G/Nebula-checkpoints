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
import { CONNECTION_STATES, OVERVIEW_PATH, connectionLook, reasonText as connectionReasonText, stateLabel as connectionStateLabel } from '../assets/assets-model.ts';
import type { Actor, Day, Decision } from '../activity/activity-model.ts';
import { actorLabel, byDay, decisionLabel, decisionLook, reasonLabel, stageLabel as activityStageLabel } from '../activity/activity-model.ts';
import type { ScanState, Severity } from '../code-security/scan-model.ts';
import {
  SCAN_STAGES, SCAN_STATES, SEVERITIES, categoryLabel, scanLook, scanReasonText, severityLabel, shortCommit, stageLabel as scanStageLabel, stateLabel as scanStateLabel,
  verdictLabel
} from '../code-security/scan-model.ts';
import { DISPOSITIONS, statusLabel } from '../code-security/standing-model.ts';
import { FIT, ZOOM } from './graph-camera.ts';
import type { CameraTarget } from './graph-camera.ts';
import { shortestPath } from './graph-path.ts';
import { clamp } from './graph-scene.ts';
import type { GraphPath } from './graph-path.ts';
import type { Basis, Bound, Evidence, RelationNode, RelationWords, Relationships, UnknownPart } from './relationships-model.ts';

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
  /* A finding's category ("secrets"), as the engine names it; null for any other kind. */
  readonly category: string | null;
  /* What else its record says, in words, for the detail. */
  readonly facts: readonly NodeFact[];
  /* Where in the workspace it is open, if anywhere. */
  readonly to: string | null;
}
/* One thing a record says: its label and its value in words; an instant is drawn as the reader's own time, a path or a rule as code. */
export type FactForm = 'time' | 'code';
export type NodeFact = readonly [label: string, value: string, as?: FactForm];

export interface WorkspaceEdge {
  readonly id: string;
  readonly source: string;
  readonly target: string;
  /* The relation's code, read source to target; relationWords says it. */
  readonly relation: string;
  readonly basis: Basis;
  /* For an inferred edge, the rule that joined its ends. */
  readonly rule: string | null;
  /* The record that holds it, and when that says it came to be, where it says. */
  readonly evidence: Evidence;
  readonly at: string | null;
  /* Until when it was so, where its reader is told; and its own words, where relationWords has others for the relation. */
  readonly until?: string | null;
  readonly words?: RelationWords;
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
export const findingPage = (assetId: string, findingId: string): string => `/workspace/findings?status=all&finding=${enc(assetId)}%2F${enc(findingId)}`;
/* The record's own key, after the kind and the scope the plane gave its id: "scan:5a1b" is 5a1b, "finding:asset/f-1" is f-1. */
const keyOf = (id: string): string => id.slice(Math.max(id.indexOf(':'), id.lastIndexOf('/')) + 1);

/* ---- What a record says, in words ---- */

const spaced = (code: string): string => code.replaceAll('_', ' ');
const from = (table: Readonly<Record<string, string>>) => (code: string): string => (Object.hasOwn(table, code) ? table[code] as string : spaced(code));
const scanStage = (code: string): string => (oneOf(SCAN_STAGES, code) ? scanStageLabel(code) : spaced(code));
/* A reason is written by the record's kind: a decision's is its author's own words, the others' a code the page has words for. */
const REASON_WORDS: Readonly<Partial<Record<RelationNode['kind'], (code: string) => string | null>>> = Object.freeze({
  connection: (code: string) => (code.endsWith('verified') ? null : connectionReasonText(code)), scan: scanReasonText, event: reasonLabel
});
const STAGE_WORDS: Readonly<Partial<Record<RelationNode['kind'], (code: string) => string>>> = Object.freeze({ scan: scanStage, event: activityStageLabel });

interface FactWords { readonly label: string; readonly say?: (value: string, kind: RelationNode['kind']) => string | null; readonly as?: FactForm }
const FACTS: Readonly<Record<string, FactWords>> = Object.freeze({
  provider: { label: 'Provider', say: from({ github: 'GitHub' }) },
  defaultBranch: { label: 'Default branch', as: 'code' },
  private: { label: 'Private' },
  presence: { label: 'Listed by GitHub', say: from({ listed: 'Yes', removed: 'No longer' }) },
  authority: { label: 'Access', say: from({ verified: 'Verified' }) },
  reason: { label: 'Reason', say: (value, kind) => (REASON_WORDS[kind] ? REASON_WORDS[kind](value) : value) },
  stage: { label: 'Stage', say: (value, kind) => (STAGE_WORDS[kind] ?? spaced)(value) },
  failedStage: { label: 'Stopped while', say: scanStage },
  findingCount: { label: 'Findings' },
  attempts: { label: 'Attempts' },
  finishedAt: { label: 'Ended', as: 'time' },
  coverage: { label: 'Coverage', say: from({ complete: 'The whole commit was read', incomplete: 'Part of the commit was read' }) },
  ruleId: { label: 'Rule', as: 'code' },
  category: { label: 'Category', say: categoryLabel },
  verdict: { label: 'Confidence', say: verdictLabel },
  path: { label: 'File', as: 'code' },
  line: { label: 'Line' },
  disposition: { label: 'Decision', say: value => (oneOf(DISPOSITIONS, value) ? statusLabel(value) : spaced(value)) },
  expiresAt: { label: 'Until', as: 'time' },
  lapsed: { label: 'Lapsed' },
  ecosystem: { label: 'Ecosystem' },
  name: { label: 'Name', as: 'code' },
  version: { label: 'Version', as: 'code' },
  source: { label: 'Known from', say: from({ lock: 'A lockfile', pin: 'An exact version in a manifest', range: 'A version range in a manifest', osv: 'OSV (osv.dev)' }) },
  direct: { label: 'Direct dependency' },
  dev: { label: 'Development only' },
  manifest: { label: 'Found in', as: 'code' },
  decision: { label: 'Outcome', say: value => (oneOf<Decision>(['allow', 'deny', 'record'], value) ? decisionLabel(value) : spaced(value)) },
  actor: { label: 'By', say: value => (oneOf<Actor>(['you', 'member', 'service'], value) ? actorLabel(value) : spaced(value)) }
});
/* The facts said among a record's identifiers instead. */
const IDENTIFYING: ReadonlySet<string> = new Set(['commit', 'purl']);
const FLAGS = Object.freeze({ true: 'Yes', false: 'No' } as const);
/* Every fact in words, a flag as yes or no; one the page has no label for is said by its name, and one whose words say nothing is left out. */
const factWords = (one: RelationNode): readonly NodeFact[] => Object.entries(one.facts).flatMap(([name, value]): NodeFact[] => {
  if (IDENTIFYING.has(name)) return [];
  const { label, say, as } = Object.hasOwn(FACTS, name) ? FACTS[name] as FactWords : { label: name, say: undefined, as: undefined };
  if (typeof value === 'boolean') return [[label, FLAGS[`${value}`]]];
  const said = typeof value === 'string' && say ? say(value, one.kind) : String(value);
  if (said === null) return [];
  return [as ? [label, said, as] : [label, said]];
});

interface Context { readonly assetId: string; readonly name: string; readonly decided: ReadonlyMap<string, string> }

/* What differs from kind to kind: a record's name, the line under it, how it looks, its identifiers and where it is open. */
type Said = Pick<WorkspaceNode, 'label' | 'detail'> & Partial<Pick<WorkspaceNode, 'look' | 'ids' | 'to'>>;
const textOf = (one: RelationNode, name: string): string | null => (typeof one.facts[name] === 'string' ? one.facts[name] as string : null);
/* A record's state without its kind: "scan:failed" is failed. */
const bareState = (one: RelationNode): string => (one.state ?? '').slice(one.kind.length + 1);
const DEPENDENCIES_PAGE = '/workspace/security/code/dependencies';
const SAY: Readonly<Record<RelationNode['kind'], (one: RelationNode, at: Context) => Said>> = Object.freeze({
  repository: (one: RelationNode, at: Context) => {
    const verified = textOf(one, 'authority') === 'verified';
    return { label: one.label, detail: `${verified ? 'Verified access' : 'No verified access'}${textOf(one, 'presence') === 'removed' ? ' · No longer listed by GitHub' : ''}`,
      look: verified ? GOOD : NEUTRAL, ids: [['Repository', at.assetId]] as const, to: `/workspace/security/code?asset=${enc(at.assetId)}` };
  },
  connection: (one: RelationNode) => {
    const state = bareState(one);
    return { label: `GitHub: ${one.label}`, detail: oneOf(CONNECTION_STATES, state) ? connectionStateLabel(state) : state, ids: [['Connection', keyOf(one.id)]] as const,
      to: '/workspace/management/integrations' };
  },
  revision: (one: RelationNode, at: Context) => ({ label: `Commit ${shortCommit(one.label)}`, detail: `A commit of ${at.name} its scans read`, ids: [['Commit', one.label]] as const }),
  scan: (one: RelationNode, at: Context) => {
    const state = bareState(one);
    const known: ScanState | null = oneOf(SCAN_STATES, state) ? state : null;
    const count = typeof one.facts.findingCount === 'number' ? `, ${one.facts.findingCount} ${one.facts.findingCount === 1 ? 'finding' : 'findings'}` : '';
    const said = known ? scanStateLabel(known) : state;
    return { label: `${said} scan of ${at.name}`, detail: `${said}${count}${textOf(one, 'coverage') === 'incomplete' ? ', read in part' : ''}`,
      look: known ? scanLook(known) : NEUTRAL, ids: [['Scan', keyOf(one.id)], ['Commit', one.label]] as const,
      to: `/workspace/security/code?asset=${enc(at.assetId)}&scan=${enc(keyOf(one.id))}` };
  },
  finding: (one: RelationNode, at: Context) => {
    const path = textOf(one, 'path');
    const line = typeof one.facts.line === 'number' ? `:${one.facts.line}` : '';
    return { label: one.label, detail: `${one.severity ? severityLabel(one.severity) : 'No severity'} · ${path ? `${path}${line}` : 'no file named'}`,
      look: one.severity ? SEVERITY_LOOKS[one.severity] : NEUTRAL, ids: [['Finding', keyOf(one.id)], ['Rule', textOf(one, 'ruleId') ?? '']] as const,
      to: findingPage(at.assetId, keyOf(one.id)) };
  },
  decision: (one: RelationNode, at: Context) => {
    const disposition = textOf(one, 'disposition');
    const finding = at.decided.get(one.id);
    return { label: `${oneOf(DISPOSITIONS, disposition) ? statusLabel(disposition) : one.label}${one.facts.lapsed === true ? ', lapsed' : ''}`,
      detail: textOf(one, 'reason') ?? 'No reason given', to: finding ? findingPage(at.assetId, keyOf(finding)) : null };
  },
  file: (one: RelationNode, at: Context) => ({ label: one.label, detail: `A file of ${at.name} a finding names` }),
  package: (one: RelationNode) => {
    const purl = textOf(one, 'purl');
    return { label: one.label, detail: `${textOf(one, 'ecosystem') ?? 'Package'} · ${one.facts.direct === true ? 'direct' : 'indirect'}${one.facts.dev === true ? ', development only' : ''}`,
      ids: purl ? [['Package URL', purl]] as const : [], to: DEPENDENCIES_PAGE };
  },
  advisory: (one: RelationNode) => ({ label: one.label, detail: 'An advisory recorded for its latest succeeded scan', look: ADVISED, ids: [['Advisory', one.label]] as const,
    to: DEPENDENCIES_PAGE }),
  event: (one: RelationNode, at: Context) => {
    const decision = textOf(one, 'decision');
    return { label: `${activityStageLabel(textOf(one, 'stage') ?? '')}: ${reasonLabel(textOf(one, 'reason') ?? '')}`, detail: at.name,
      look: oneOf<Decision>(['allow', 'deny', 'record'], decision) ? decisionLook(decision) : NEUTRAL, ids: [['Record', keyOf(one.id)]] as const, to: '/workspace/activity' };
  }
});
/* A record of a repository's read as the map and the list say it. */
const nodeOf = (one: RelationNode, at: Context): WorkspaceNode => ({
  id: one.id, kind: one.kind, severity: one.severity, state: one.state, category: one.kind === 'finding' ? textOf(one, 'category') : null, assetId: at.assetId, at: one.at,
  facts: factWords(one), ids: [], to: null, look: NEUTRAL, ...SAY[one.kind](one, at)
});

/* The graph the reads hold. A read that failed (null, or absent) adds nothing, and takes nothing from the others. */
export function buildWorkspaceGraph(reads: GraphReads): WorkspaceGraph {
  const nodes = new Map<string, WorkspaceNode>();
  const edges = new Map<string, WorkspaceEdge>();
  /* Keyed by its ends, so the plane's word on a relation the overview also names (verified, say) replaces the overview's. */
  const join = (edge: WorkspaceEdge): void => { if (nodes.has(edge.source) && nodes.has(edge.target)) edges.set(`${edge.source}>${edge.target}`, edge); };
  const names = new Map<string, string>();

  reads.overview?.connections.forEach(connection => nodes.set(`connection:${connection.connectionId}`, {
    id: `connection:${connection.connectionId}`, kind: 'connection', label: `GitHub: ${connection.accountLogin}`,
    detail: connectionStateLabel(connection.state), look: connectionLook(connection), severity: null, state: null, category: null, assetId: null, at: connection.verifiedAt,
    ids: [['Connection', connection.connectionId], ['Installation', String(connection.installationId)]], facts: [], to: '/workspace/management/integrations'
  }));
  reads.overview?.repositories.forEach(one => {
    names.set(one.assetId, one.fullName);
    nodes.set(repositoryId(one.assetId), {
      id: repositoryId(one.assetId), kind: 'repository', label: one.fullName, detail: one.selected ? 'Selected' : 'Not selected', look: NEUTRAL,
      severity: null, state: null, category: null, assetId: one.assetId, at: null, ids: [['Repository', one.assetId]], facts: [], to: `/workspace/security/code?asset=${enc(one.assetId)}`
    });
    join({ id: `lists:connection:${one.connectionId}>${repositoryId(one.assetId)}`, source: `connection:${one.connectionId}`, target: repositoryId(one.assetId),
      relation: 'lists', basis: 'observed', rule: null, evidence: { record: 'nv_asset_repositories', key: one.assetId, path: OVERVIEW_PATH }, at: null });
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
    document.edges.forEach(join);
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
  /* A finding's category, as the engine names it. */
  readonly category: string | 'all';
  /* Whether relations inferred by a rule are shown beside those recorded. */
  readonly inferred: boolean;
}
export const ALL_KINDS: ReadonlySet<NodeKind> = new Set(NODE_KINDS);
export const NO_GRAPH_FILTERS: GraphFilters = Object.freeze({ kinds: ALL_KINDS, severity: 'all', assetId: 'all', state: 'all', category: 'all', inferred: true });
/* How many filters differ from the view with none set. */
export const filtersSet = (filters: GraphFilters): number =>
  (['severity', 'assetId', 'state', 'category', 'inferred'] as const).filter(key => filters[key] !== NO_GRAPH_FILTERS[key]).length + (filters.kinds.size < ALL_KINDS.size ? 1 : 0);

/* What a node hangs from: a finding from its scan, a decision from its finding, an event from what it is about. */
const PARENT_KINDS: Readonly<Record<NodeKind, readonly NodeKind[]>> = Object.freeze({
  connection: [], repository: [], revision: ['scan'], scan: ['repository'], finding: ['scan'], decision: ['finding'], file: ['finding'],
  package: ['scan'], advisory: ['package', 'finding'], event: ['finding', 'scan', 'repository']
});

/*
 * The graph the filters let through. A filter narrows the kind it is about -- a severity or a category, findings; a
 * state, scans or findings -- and what hangs from a node it hides goes with it, so nothing is left joined to nothing it
 * was about. Connections and repositories stay as context, unless a repository is chosen.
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
  const wanted = (node: WorkspaceNode | undefined): boolean => node?.kind === 'finding'
    && (filters.severity === 'all' || node.severity === filters.severity) && (filters.category === 'all' || node.category === filters.category);
  const byFinding = filters.severity !== 'all' || filters.category !== 'all';
  const own = (node: WorkspaceNode): boolean => {
    if (!filters.kinds.has(node.kind)) return false;
    if (filters.assetId !== 'all' && node.kind !== 'connection' && node.assetId !== filters.assetId) return false;
    if (byFinding && node.kind === 'finding' && !wanted(node)) return false;
    if (byFinding && node.kind === 'scan' && !graph.edges.some(edge => edge.source === node.id && wanted(byId.get(edge.target)))) return false;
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
  return { nodes, edges: graph.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target) && (filters.inferred || edge.basis !== 'inferred')) };
}

/* What a search reads of a node, whichever experience it is from: its words, what its record says and its identifiers. */
interface Searched {
  readonly id: string; readonly label: string; readonly detail: string; readonly status?: string;
  readonly facts?: readonly NodeFact[]; readonly ids?: readonly (readonly [string, string])[];
}
const searchedText = (node: Searched): string => [node.label, node.detail, node.status ?? '', ...(node.facts ?? []).map(([, value]) => value), ...(node.ids ?? []).map(([, value]) => value)].join(' ').toLowerCase();
/* The nodes that hold every word searched for, in any case: a full commit, a package's URL or a rule finds its record too. */
export function searchNodes(nodes: readonly Searched[], query: string): ReadonlySet<string> {
  /* Words split on runs of white space: "sql  injection" is two words; "sql" is one.
     https://regex101.com/?flavor=javascript&regex=%5Cs%2B&testString=sql%20%20injection%0Asql */
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return new Set();
  return new Set(nodes.filter(node => { const text = searchedText(node); return words.every(word => text.includes(word)); }).map(node => node.id));
}

/* ---- Focus and paths -------------------------------------------------------------------------------------------- */

/* A kind's place from the connection down: what ranks lower is what a node hangs from. */
const rank = (kind: NodeKind): number => NODE_KINDS.indexOf(kind);
/* The other end of an edge from a node, or null when the edge does not touch it. */
const otherEnd = (edge: WorkspaceEdge, id: string): string | null => {
  if (edge.source === id) return edge.target;
  return edge.target === id ? edge.source : null;
};
/* The edges at each node, in their order: gone through once, so that a walk looks only at those that touch where it is. */
export function edgesByEnd(edges: readonly WorkspaceEdge[]): ReadonlyMap<string, readonly WorkspaceEdge[]> {
  const touching = new Map<string, WorkspaceEdge[]>();
  edges.forEach(edge => [edge.source, edge.target].forEach(end => {
    const held = touching.get(end);
    if (held) held.push(edge); else touching.set(end, [edge]);
  }));
  return touching;
}

/*
 * What a node is part of: what it hangs from, up to its connection; what hangs from it, down to its decisions and the
 * records about them; the records about the scans above it; and, one step away, what an inferred edge joins it to.
 * A finding focused shows its scan, repository, connection, decision, and the records of its scan and of its decision.
 */
export function focusOf(nodes: readonly WorkspaceNode[], edges: readonly WorkspaceEdge[], id: string): { readonly nodes: ReadonlySet<string>; readonly edges: ReadonlySet<string> } {
  const byId = new Map(nodes.map(node => [node.id, node]));
  const start = byId.get(id);
  if (!start) return { nodes: new Set(), edges: new Set() };
  const touching = edgesByEnd(edges.filter(edge => edge.basis !== 'inferred'));
  /* Everything reached from a node by recorded edges that only go up (or only down) the kinds; events are never above. */
  const walk = (from: string, up: boolean, seen: Set<string> = new Set([from])): Set<string> => {
    const at = byId.get(from);
    if (!at) return seen;
    touching.get(from)?.forEach(edge => {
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
  [...kept].filter(one => byId.get(one)?.kind === 'scan').forEach(scan => touching.get(scan)?.forEach(edge => {
    if (edge.target === scan && byId.get(edge.source)?.kind === 'event') kept.add(edge.source);
    if (edge.source === scan && byId.get(edge.target)?.kind === 'revision') kept.add(edge.target);
  }));
  /* Inferred: whatever joins the node itself, and the records joined to anything kept (a decision's record); of the nodes given, and no other. */
  edges.filter(edge => edge.basis === 'inferred' && byId.has(edge.source) && byId.has(edge.target)).forEach(edge => {
    const touches = edge.source === id || edge.target === id;
    const record = (kept.has(edge.target) && byId.get(edge.source)?.kind === 'event') || (kept.has(edge.source) && byId.get(edge.target)?.kind === 'event');
    if (touches || record) { kept.add(edge.source); kept.add(edge.target); }
  });
  return { nodes: kept, edges: new Set(edges.filter(edge => kept.has(edge.source) && kept.has(edge.target)).map(edge => edge.id)) };
}

/*
 * How two nodes are joined: the fewest relations, each walked either way (graph-path.ts). Over recorded relations alone,
 * unless inferred ones are asked for too: a shorter way by a rule never takes the place of one the records hold.
 */
export const pathBetween = (nodes: readonly { readonly id: string }[], edges: readonly WorkspaceEdge[], from: string, to: string, inferred = false): GraphPath<WorkspaceEdge> | null =>
  shortestPath(nodes, inferred ? edges : edges.filter(edge => edge.basis !== 'inferred'), from, to);

/* The relations of one node, each with the node at its other end, the way a reader would say them from this one. */
export function relationsOf<N extends { readonly id: string }>(nodes: readonly N[], edges: readonly WorkspaceEdge[], id: string): readonly { readonly edge: WorkspaceEdge; readonly other: N; readonly outward: boolean }[] {
  const byId = new Map(nodes.map(node => [node.id, node]));
  return edges.flatMap(edge => {
    const outward = edge.source === id;
    const other = byId.get(outward ? edge.target : edge.source);
    return (outward || edge.target === id) && other ? [{ edge, other, outward }] : [];
  });
}

/* ---- When each came to be ------------------------------------------------------------------------------------- */

type Dated<N> = N & { readonly at: string };
export interface Timeline<N> { readonly days: readonly Day<Dated<N>>[]; readonly undated: readonly N[] }
/* The nodes by the day each came to be, newest first; those whose record gives no time stand apart, never dated by another's. */
export function timelineOf<N extends { readonly at: string | null; readonly label: string }>(nodes: readonly N[], dayOf?: (at: string) => string): Timeline<N> {
  const dated = nodes.filter((node): node is Dated<N> => node.at !== null).sort((a, b) => b.at.localeCompare(a.at) || a.label.localeCompare(b.label));
  return { days: byDay(dated, dayOf), undated: nodes.filter(node => node.at === null) };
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
  readonly id: string; readonly kind: string; readonly label: string; readonly assetId: string | null; readonly at: string | null; readonly severity: string | null;
}
/* One experience's columns: its kinds left to right and their words, the kind whose name groups the others, and its severities, most severe first. */
export interface Columns<K extends string> {
  readonly kinds: readonly K[]; readonly label: (kind: K, count?: number) => string; readonly hub: K; readonly severities: readonly string[];
  /* What each holds, in a sentence, where its name does not say. */
  readonly about?: (kind: K) => string;
}
export const CODE_COLUMNS: Columns<NodeKind> = Object.freeze({ kinds: NODE_KINDS, label: kindLabel, hub: 'repository', severities: SEVERITIES });

export interface Placed<N = WorkspaceNode> { readonly node: N; readonly x: number; readonly y: number }
export interface Layout<N = WorkspaceNode> {
  readonly placed: readonly Placed<N>[];
  /* Per kind, how many were not drawn because the column was full. */
  readonly hidden: Readonly<Partial<Record<string, number>>>;
  readonly box: { readonly minX: number; readonly minY: number; readonly maxX: number; readonly maxY: number };
  /* Where a line across parts what is of one from what is of the next, if anything does. */
  readonly rules?: readonly number[];
}

/*
 * Columns, left to right as a reader follows a finding back: connection, repository, scan, finding, decision, then the
 * recorded events. Within a column, by repository name so a repository's things sit level with it, then the most
 * severe or newest first. Kinds with nothing to show take no column. Another experience names its own columns. What a
 * search matched (`first`) stands before the rest, so no match is among the rows a full column leaves out.
 */
const NONE_FIRST: ReadonlySet<string> = new Set();
export function layoutColumns<N extends Columned>(nodes: readonly N[], columns: Omit<Columns<string>, 'label' | 'about'> = CODE_COLUMNS, first: ReadonlySet<string> = NONE_FIRST): Layout<N> {
  const names = new Map(nodes.filter(node => node.kind === columns.hub).map(node => [node.assetId, node.label]));
  const repoOf = (node: N): string => names.get(node.assetId) ?? '';
  /* Most severe first; a node with no severity after every one that has. */
  const severityRank = (severity: string | null): number => (severity ? columns.severities.indexOf(severity) : columns.severities.length);
  const order = (a: N, b: N): number => Number(first.has(b.id)) - Number(first.has(a.id)) || repoOf(a).localeCompare(repoOf(b))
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

const HALF = 0.5;
const half = (length: number): number => length * HALF;
interface Corner { readonly x: number; readonly y: number }
/* The room between two columns, and between two rows. */
const COLUMN_GAP = COLUMN_W - NODE_W;
const ROW_GAP = ROW_H - NODE_H;
/* A bend between two points a column's gap apart, level at both ends. */
const bend = (x1: number, y1: number, x2: number, y2: number): string => `C${half(x1 + x2)} ${y1} ${half(x1 + x2)} ${y2} ${x2} ${y2}`;
/*
 * The line from one node to another, each given by its top left corner: from its right to the other's left, or back when
 * the other stands to its left. One that spans a column goes along the gap beside its own row, never behind a node it
 * does not join, which would read as joined to it; two of one column are joined by a loop at their right.
 */
export function edgeLine(source: Corner, target: Corner): string {
  const y1 = source.y + half(NODE_H), y2 = target.y + half(NODE_H);
  const right = source.x + NODE_W;
  if (source.x === target.x) return `M${right} ${y1} C${right + COLUMN_GAP} ${y1} ${right + COLUMN_GAP} ${y2} ${right} ${y2}`;
  const forward = target.x > source.x;
  const x1 = forward ? right : source.x, x2 = forward ? target.x : target.x + NODE_W;
  if (Math.abs(x2 - x1) <= COLUMN_GAP) return `M${x1} ${y1} ${bend(x1, y1, x2, y2)}`;
  const lane = target.y < source.y ? source.y - half(ROW_GAP) : source.y + NODE_H + half(ROW_GAP);
  const step = forward ? COLUMN_GAP : -COLUMN_GAP;
  return `M${x1} ${y1} ${bend(x1, y1, x1 + step, lane)} L${x2 - step} ${lane} ${bend(x2 - step, lane, x2, y2)}`;
}

/* How large a node is drawn, and the room between two columns and between two rows, on a map that has others than the hub's. */
export interface Grid { readonly width: number; readonly height: number; readonly columnGap: number; readonly rowGap: number }
export const GRID: Grid = Object.freeze({ width: NODE_W, height: NODE_H, columnGap: COLUMN_GAP, rowGap: ROW_GAP });

/* A line from point to point, level and upright in turn, each corner rounded as far as the stretches beside it leave room. */
const ROUND = 7;
const far = (a: Corner, b: Corner): number => Math.abs(b.x - a.x) + Math.abs(b.y - a.y);
const along = (a: Corner, b: Corner, length: number): string => { const part = length / Math.max(far(a, b), 1); return `${a.x + (b.x - a.x) * part} ${a.y + (b.y - a.y) * part}`; };
const cornered = (points: readonly Corner[]): string => points.map((point, at) => {
  const [before, after] = [points[at - 1], points[at + 1]];
  if (!before || !after) return `${before ? 'L' : 'M'}${point.x} ${point.y}`;
  const round = Math.min(ROUND, half(far(before, point)), half(far(point, after)));
  return `L${along(point, before, round)}Q${point.x} ${point.y} ${along(point, after, round)}`;
}).join('');
/* One of a few places across a gap, between two shares of it, by a node's row or its column. */
const PLACES = 4;
const placeIn = (gap: number, at: number, from: number, to: number): number => Math.round(gap * (from + (to - from) * ((at % PLACES) + 1) / PLACES));
/* How far across a gap a line turns last, and how low in the gap between two rows it passes last. */
const LAST_TURN = 0.9;
const LAST_LEVEL = 0.8;
/*
 * The line from one node to another on a map where a node has many relations: only level and upright, so that all lines
 * of one node leave on one stem and forty of them are a comb and not a fan. The stems of nodes in rows beside each other,
 * and the levels of columns beside each other, stand apart: the line of one never runs on in that of another. As above,
 * none passes behind a node, and two of one column are joined at their right.
 */
export function stemLine(source: Corner, target: Corner, { width, height, columnGap, rowGap }: Grid): string {
  const [row, column] = [Math.round(source.y / (height + rowGap)), Math.round(source.x / (width + columnGap))];
  const [y1, y2] = [source.y + half(height), target.y + half(height)];
  const forward = target.x >= source.x, way = forward ? 1 : -1;
  const x1 = forward ? source.x + width : source.x, x2 = target.x + (target.x > source.x ? 0 : width);
  const stem = x1 + way * placeIn(columnGap, row, 0, HALF);
  if (Math.abs(x2 - x1) <= columnGap) return y1 === y2 && x1 !== x2 ? cornered([{ x: x1, y: y1 }, { x: x2, y: y2 }]) : cornered([{ x: x1, y: y1 }, { x: stem, y: y1 }, { x: stem, y: y2 }, { x: x2, y: y2 }]);
  const level = (target.y < source.y ? source.y - rowGap : source.y + height) + placeIn(rowGap, column, 0, LAST_LEVEL), turn = x2 - way * (columnGap - placeIn(columnGap, column, HALF, LAST_TURN));
  return cornered([{ x: x1, y: y1 }, { x: stem, y: y1 }, { x: stem, y: level }, { x: turn, y: level }, { x: turn, y: y2 }, { x: x2, y: y2 }]);
}

export interface Size { readonly width: number; readonly height: number }
/* What the map's tools cover at the stage's edges, in pixels. */
const EDGE_ROOM = 24;
const TOOLS_ROOM = 56;
export const STAGE_INSETS = Object.freeze({ left: EDGE_ROOM, right: EDGE_ROOM, top: TOOLS_ROOM, bottom: EDGE_ROOM });
/* The least a node is drawn at unasked: its name stands at 11 pixels or more. */
const READABLE = 0.92;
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
  /* All of it is asked for by name, so no least zoom holds it back: a full column of a small screen is drawn as small as it takes. */
  const zoom = whole ? Math.min(fit, FIT.max) : clamp(Math.max(fit, READABLE), ZOOM.min, FIT.max);
  const spanW = (box.maxX - box.minX) * zoom, spanH = (box.maxY - box.minY) * zoom;
  const across = centre === null ? STAGE_INSETS.left : clamp(STAGE_INSETS.left + half(roomW) - (centre - box.minX) * zoom, STAGE_INSETS.left + roomW - spanW, STAGE_INSETS.left);
  const left = spanW <= roomW ? STAGE_INSETS.left + half(roomW - spanW) : across;
  const top = STAGE_INSETS.top + Math.max(0, half(roomH - spanH));
  return { zoom, panX: left - half(size.width) - box.minX * zoom, panY: top - half(size.height) - box.minY * zoom };
}
/* How high a stage has to be for a box of the map to be read in it whole. */
export const frameHeight = ({ minY, maxY }: Box): number => (maxY - minY) * READABLE + STAGE_INSETS.top + STAGE_INSETS.bottom;
/* The camera with a box of the map in sight: as it is where that is so, or else moved, across or down, to have it in the middle as far as the map goes on. */
export function reveal(camera: CameraTarget, size: Size, box: Box, map: Box): CameraTarget {
  const { zoom } = camera;
  /* `at` is where the map's own nought stands on the stage, and `low` to `high` what its tools leave free. */
  const shift = (at: number, [from, to]: readonly [number, number], [first, last]: readonly [number, number], low: number, high: number): number => {
    if (at + from * zoom >= low && at + to * zoom <= high) return 0;
    const middle = half(low + high) - at - half(from + to) * zoom, [least, most] = [high - at - last * zoom, low - at - first * zoom];
    return least < most ? clamp(middle, least, most) : middle;
  };
  return {
    zoom,
    panX: camera.panX + shift(half(size.width) + camera.panX, [box.minX, box.maxX], [map.minX, map.maxX], STAGE_INSETS.left, size.width - STAGE_INSETS.right),
    panY: camera.panY + shift(half(size.height) + camera.panY, [box.minY, box.maxY], [map.minY, map.maxY], STAGE_INSETS.top, size.height - STAGE_INSETS.bottom)
  };
}
