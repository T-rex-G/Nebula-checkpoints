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
import { heaped, passedOn } from './bench-model.ts';
import type { BenchNode, Column, GroupBy, Icon, Lanes, Telling } from './bench-model.ts';
import { shortestPath } from './map-geometry.ts';
import type { GraphPath } from './map-geometry.ts';
import { nameFor } from './record-text.ts';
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

/* A record of the hub. Its label is a name, a title or what happened, and never an id: those are among its identifiers, to be copied. */
export interface WorkspaceNode extends BenchNode {
  readonly kind: NodeKind;
  readonly severity: Severity | null;
  /* The state a filter narrows by, as kind:state ("scan:failed", "finding:open"); null for a kind no filter narrows. */
  readonly state: string | null;
  /* A finding's category ("secrets"), as the engine names it; null for any other kind. */
  readonly category: string | null;
}
const ICON_OF: Readonly<Record<NodeKind, Icon>> = Object.freeze({
  connection: 'connection', repository: 'repository', revision: 'commit', scan: 'scan', finding: 'finding', decision: 'decision', file: 'file', package: 'version', advisory: 'advisory', event: 'event'
});
/*
 * What the time of a record is the time of. This read dates a scan by when it was asked for and a finding by the scan
 * that saw it last, where an investigation dates them by the end of the scan and by the first that saw it: each says so.
 */
const DATED: Readonly<Record<NodeKind, string>> = Object.freeze({
  connection: 'Verified', repository: 'Last updated', revision: '', scan: 'Requested', finding: 'Last observed', decision: 'Decided', file: '', package: '', advisory: '', event: 'Recorded'
});
/* What every record of the hub has alike: this read holds no past, so nothing in it is over. */
const plainOf = (kind: NodeKind) => ({ word: KIND_WORDS[kind].one, icon: ICON_OF[kind], dated: [DATED[kind], ''], until: null, isConclusion: false, isOver: false } as const);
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
const ENDED: Look = Object.freeze({ tone: 'serious', glyph: 'alert' });
const DOT: Look = Object.freeze({ tone: 'neutral', glyph: 'dot' });
const HELD: Look = Object.freeze({ tone: 'neutral', glyph: 'check' });
/* A repository that nobody opened yet: nothing of it was read, which is no state of its own. */
const SHUT: Look = Object.freeze({ tone: 'pending', glyph: 'ring' });
export const NOT_OPENED = 'Not opened';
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

/* `matched` are the packages that an advisory names. */
interface Context { readonly assetId: string; readonly name: string; readonly decided: ReadonlyMap<string, string>; readonly matched: ReadonlySet<string> }

/* What differs from kind to kind: a record's name, what may be said of it now, the line under it, how it looks, its identifiers and where it is open. */
type Said = Pick<WorkspaceNode, 'label' | 'detail'> & Partial<Pick<WorkspaceNode, 'status' | 'look' | 'ids' | 'to'>>;
const textOf = (one: RelationNode, name: string): string | null => (typeof one.facts[name] === 'string' ? one.facts[name] as string : null);
/* A record's state without its kind: "scan:failed" is failed. */
const bareState = (one: RelationNode): string => (one.state ?? '').slice(one.kind.length + 1);
const DEPENDENCIES_PAGE = '/workspace/security/code/dependencies';
const SAY: Readonly<Record<RelationNode['kind'], (one: RelationNode, at: Context) => Said>> = Object.freeze({
  repository: (one: RelationNode, at: Context) => {
    const verified = textOf(one, 'authority') === 'verified';
    return { label: one.label, status: verified ? 'Verified access' : 'No verified access', detail: textOf(one, 'presence') === 'removed' ? 'No longer listed by GitHub' : 'Opened: its records are shown',
      look: verified ? GOOD : ENDED, ids: [['Repository', at.assetId]] as const, to: `/workspace/security/code?asset=${enc(at.assetId)}` };
  },
  connection: (one: RelationNode) => {
    const state = bareState(one);
    return { label: `GitHub: ${one.label}`, status: oneOf(CONNECTION_STATES, state) ? connectionStateLabel(state) : state, detail: 'A GitHub account that this workspace is connected to', ids: [['Connection', keyOf(one.id)]] as const,
      to: '/workspace/management/integrations' };
  },
  revision: (one: RelationNode, at: Context) => ({ label: `Commit ${shortCommit(one.label)}`, detail: `A commit of ${at.name} its scans read`, ids: [['Commit', one.label]] as const }),
  scan: (one: RelationNode, at: Context) => {
    const state = bareState(one);
    const known: ScanState | null = oneOf(SCAN_STATES, state) ? state : null;
    const count = typeof one.facts.findingCount === 'number' ? `${one.facts.findingCount} ${one.facts.findingCount === 1 ? 'finding' : 'findings'}` : 'No count of findings';
    return { label: `Scan of ${shortCommit(one.label)}`, status: known ? scanStateLabel(known) : state, detail: `${count}${textOf(one, 'coverage') === 'incomplete' ? ', read in part' : ''} · ${at.name}`,
      look: known ? scanLook(known) : NEUTRAL, ids: [['Scan', keyOf(one.id)], ['Commit', one.label]] as const,
      to: `/workspace/security/code?asset=${enc(at.assetId)}&scan=${enc(keyOf(one.id))}` };
  },
  finding: (one: RelationNode, at: Context) => {
    const path = textOf(one, 'path'), verdict = textOf(one, 'verdict'), state = bareState(one);
    const line = typeof one.facts.line === 'number' ? `:${one.facts.line}` : '';
    const grave = one.severity ? severityLabel(one.severity) : 'No severity';
    return { label: one.label, status: oneOf(DISPOSITIONS, state) ? statusLabel(state) : state, detail: `${verdict ? `${grave}, ${verdictLabel(verdict).toLowerCase()}` : grave} · ${path ? `${path}${line}` : 'no file named'}`,
      look: DOT, ids: [['Finding', keyOf(one.id)], ['Rule', textOf(one, 'ruleId') ?? '']] as const, to: findingPage(at.assetId, keyOf(one.id)) };
  },
  decision: (one: RelationNode, at: Context) => {
    const disposition = textOf(one, 'disposition');
    const finding = at.decided.get(one.id), isLapsed = one.facts.lapsed === true;
    return { label: oneOf(DISPOSITIONS, disposition) ? statusLabel(disposition) : one.label, status: isLapsed ? 'Lapsed' : 'In force', look: isLapsed ? NEUTRAL : HELD,
      detail: textOf(one, 'reason') ?? 'No reason given', to: finding ? findingPage(at.assetId, keyOf(finding)) : null };
  },
  file: (one: RelationNode, at: Context) => ({ label: one.label, detail: `A file of ${at.name} a finding names` }),
  package: (one: RelationNode, at: Context) => {
    const purl = textOf(one, 'purl');
    return { label: one.label, ...(at.matched.has(one.id) ? { status: 'Named by an advisory', look: ADVISED } : {}), detail: `${textOf(one, 'ecosystem') ?? 'Package'} · ${one.facts.direct === true ? 'direct' : 'indirect'}${one.facts.dev === true ? ', development only' : ''}`,
      ids: purl ? [['Package URL', purl]] as const : [], to: DEPENDENCIES_PAGE };
  },
  advisory: (one: RelationNode) => ({ label: one.label, detail: 'An advisory recorded for its latest succeeded scan', look: DOT, ids: [['Advisory', one.label]] as const,
    to: DEPENDENCIES_PAGE }),
  event: (one: RelationNode, at: Context) => {
    const decision = textOf(one, 'decision'), isKnown = oneOf<Decision>(['allow', 'deny', 'record'], decision);
    return { label: `${activityStageLabel(textOf(one, 'stage') ?? '')}: ${reasonLabel(textOf(one, 'reason') ?? '')}`, status: isKnown ? decisionLabel(decision) : '', detail: at.name,
      look: isKnown ? decisionLook(decision) : NEUTRAL, ids: [['Record', keyOf(one.id)]] as const, to: '/workspace/activity' };
  }
});
/* A record of a repository's read as the map and the list say it. */
const nodeOf = (one: RelationNode, at: Context): WorkspaceNode => ({
  ...plainOf(one.kind), id: one.id, kind: one.kind, severity: one.severity, state: one.state, category: one.kind === 'finding' ? textOf(one, 'category') : null, assetId: at.assetId, at: one.at,
  facts: factWords(one), ids: [], to: null, look: NEUTRAL, status: '', ...SAY[one.kind](one, at)
});

/* The graph the reads hold. A read that failed (null, or absent) adds nothing, and takes nothing from the others. */
export function buildWorkspaceGraph(reads: GraphReads): WorkspaceGraph {
  const nodes = new Map<string, WorkspaceNode>();
  const edges = new Map<string, WorkspaceEdge>();
  /* Keyed by its ends, so the plane's word on a relation the overview also names (verified, say) replaces the overview's. */
  const join = (edge: WorkspaceEdge): void => { if (nodes.has(edge.source) && nodes.has(edge.target)) edges.set(`${edge.source}>${edge.target}`, edge); };
  const names = new Map<string, string>();

  reads.overview?.connections.forEach(connection => nodes.set(`connection:${connection.connectionId}`, {
    ...plainOf('connection'), id: `connection:${connection.connectionId}`, kind: 'connection', label: `GitHub: ${nameFor(connection.accountLogin)}`, status: connectionStateLabel(connection.state),
    detail: 'A GitHub account that this workspace is connected to', look: connectionLook(connection), severity: null, state: null, category: null, assetId: null, at: connection.verifiedAt,
    ids: [['Connection', connection.connectionId], ['Installation', String(connection.installationId)]], facts: [], to: '/workspace/management/integrations'
  }));
  reads.overview?.repositories.forEach(one => {
    names.set(one.assetId, nameFor(one.fullName));
    nodes.set(repositoryId(one.assetId), {
      ...plainOf('repository'), id: repositoryId(one.assetId), kind: 'repository', label: nameFor(one.fullName), status: NOT_OPENED, detail: `${one.selected ? 'Selected' : 'Not selected'} for scans · choose it to read how its records relate`, look: SHUT,
      severity: null, state: null, category: null, assetId: one.assetId, at: null, ids: [['Repository', one.assetId]], facts: [], to: `/workspace/security/code?asset=${enc(one.assetId)}`
    });
    join({ id: `lists:connection:${one.connectionId}>${repositoryId(one.assetId)}`, source: `connection:${one.connectionId}`, target: repositoryId(one.assetId),
      relation: 'lists', basis: 'observed', rule: null, evidence: { record: 'nv_asset_repositories', key: one.assetId, path: OVERVIEW_PATH }, at: null });
  });

  const notes: ReadNote[] = [];
  reads.documents.forEach(document => {
    const name = names.get(document.assetId) ?? document.nodes.find(one => one.kind === 'repository')?.label ?? 'a repository';
    const decided = new Map(document.edges.filter(edge => edge.relation === 'decided').map(edge => [edge.target, edge.source]));
    const matched = new Set(document.edges.filter(edge => edge.relation === 'matches').map(edge => edge.source));
    document.nodes.forEach(one => {
      /* The overview's connection says whether its proof is fresh; the read's says only its state. */
      if (one.kind === 'connection' && nodes.has(one.id)) return;
      nodes.set(one.id, nodeOf(one, { assetId: document.assetId, name, decided, matched }));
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
 * How two nodes are joined: the fewest relations, each walked either way (map-geometry.ts). Over recorded relations alone,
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

/* ---- What a record is worth ----------------------------------------------------------------------------------------- */

/* How each kind is known: whose word it is, and what nobody has seen or checked. */
const KNOWN_BY: Readonly<Record<NodeKind, string>> = Object.freeze({
  connection: 'GitHub said so when the connection was verified last.', repository: 'GitHub lists it for a connection of this workspace.', revision: 'A scan read this commit. The code itself is not kept.',
  scan: 'The service ran it and wrote down how it went.', finding: 'The engine found it in the code of the scan that is named below. Whether it was ever used against you is not known here.',
  decision: 'A member decided this. It says what is to be done about the finding, and not whether the finding is right.', file: 'A finding names it. The code itself is not kept.',
  package: 'The latest succeeded scan listed it. Nobody has seen it deployed.', advisory: 'It was recorded with the latest succeeded scan. It names a package by its version, and does not say that the fault can be reached.',
  event: 'The activity of this workspace has it, written when it happened.'
});
export const knownBy = ({ kind, status }: Pick<WorkspaceNode, 'kind' | 'status'>): string => (kind === 'repository' && status === NOT_OPENED ? `${KNOWN_BY[kind]} How its records relate was not read yet.` : KNOWN_BY[kind]);

/* ---- Lanes, columns and groups ----------------------------------------------------------------------------------- */

export const CODE_LANES: Lanes = Object.freeze({ kinds: NODE_KINDS, label: (kind: string, count?: number) => kindLabel(kind as NodeKind, count) });
/* What hangs from a scan stands after it, and what hangs from that after that: a finding with its decision and its file, a package with the advisories that name it. */
export const CODE_COLUMNS: readonly Column[] = Object.freeze([
  { label: 'Connection', kinds: ['connection'] }, { label: 'Repositories', kinds: ['repository'] }, { label: 'Scans and commits', kinds: ['scan', 'revision'] },
  { label: 'Findings and packages', kinds: ['finding', 'package'] }, { label: 'Decisions, files, advisories', kinds: ['decision', 'advisory', 'file'] }, { label: 'Activity', kinds: ['event'] }
]);

/*
 * The records in the order each lane tells them: those of one repository together, by its name, the most severe first
 * and then the newest. A severity is ranked by the scale of whoever gave it.
 */
export function inOrder<N extends BenchNode>(nodes: readonly N[], hub: string, severities: readonly string[]): readonly N[] {
  const names = new Map(nodes.filter(node => node.kind === hub).map(node => [node.assetId, node.label]));
  const nameOf = (node: N): string => names.get(node.assetId) ?? '', rankOf = ({ severity }: N): number => (severity ? severities.indexOf(severity) : severities.length);
  return [...nodes].sort((a, b) => nameOf(a).localeCompare(nameOf(b)) || rankOf(a) - rankOf(b) || (b.at ?? '').localeCompare(a.at ?? '') || a.label.localeCompare(b.label));
}

/* What an opened repository has much of, and what a reader looks for only once they know what: packages that no advisory names, the files of its findings, the scans before the latest. */
const HEAPS: Telling['heaps'] = Object.freeze({
  commits: heaped('commit', 'commit read', 'commits read'), earlier: heaped('scan', 'earlier scan', 'earlier scans'), packages: heaped('version', 'package that no advisory names', 'packages that no advisory names'),
  files: heaped('file', 'file that findings name', 'files that findings name'), events: heaped('event', 'recorded event', 'recorded events')
});
const HEAP_OF: Readonly<Partial<Record<NodeKind, string>>> = Object.freeze({ revision: 'commits', file: 'files', event: 'events' });
function heapsOf({ nodes, edges }: WorkspaceGraph): ReadonlyMap<string, string> {
  const matched = new Set(edges.filter(edge => edge.relation === 'matches').map(edge => edge.source)), telling = new Set(edges.filter(edge => edge.relation === 'found' || edge.relation === 'listed').map(edge => edge.source));
  const latest = new Map<string | null, WorkspaceNode>();
  nodes.filter(one => one.kind === 'scan').forEach(one => { if ((one.at ?? '') >= (latest.get(one.assetId)?.at ?? '')) latest.set(one.assetId, one); });
  const heapOf = (one: WorkspaceNode): string | null => {
    if (one.kind === 'package') return matched.has(one.id) ? null : 'packages';
    /* The latest scan, and the one whose findings and packages are told, are what a reader asks about. */
    if (one.kind === 'scan') return telling.has(one.id) || latest.get(one.assetId)?.id === one.id ? null : 'earlier';
    return HEAP_OF[one.kind] ?? null;
  };
  return new Map(nodes.flatMap(one => { const heap = heapOf(one); return heap === null ? [] : [[one.id, heap] as const]; }));
}
/*
 * The hub in groups. By repository each that was opened is one, and open, for a reader has just asked for it. By commit
 * it is what the scans of that commit have: which findings are of it is the word of the scan that found them.
 */
export function hubTelling(graph: WorkspaceGraph, by: GroupBy = 'asset'): Telling {
  const isByCommit = by === 'commit', unknown = new Map(isByCommit ? [] : graph.notes.map(note => [`asset:${note.assetId}`, note.unknown.length + note.cut.length] as const));
  const first = graph.nodes.filter(one => one.kind === (isByCommit ? 'revision' : 'repository')).sort((a, b) => a.label.localeCompare(b.label));
  const keyOne = (one: WorkspaceNode): string => (isByCommit ? one.id.replace('revision:', 'commit:') : `asset:${one.assetId ?? ''}`);
  const commits = new Map(first.map(one => [one.id, keyOne(one)] as const)), scans = new Map(passedOn(graph.edges, 'read', commits, true));
  const groupOf = isByCommit ? new Map([...commits, ...scans, ...passedOn(graph.edges, 'found', scans), ...passedOn(graph.edges, 'listed', scans)])
    : new Map(graph.nodes.flatMap(one => (one.assetId ? [[one.id, `asset:${one.assetId}`] as const] : [])));
  return {
    groups: new Map(first.map(one => [keyOne(one), { label: one.label, icon: ICON_OF[one.kind], kind: isByCommit ? 'scan' : 'repository' }] as const)), groupOf, heaps: HEAPS, heapOf: heapsOf(graph), isOpen: () => !isByCommit, unknown
  };
}
