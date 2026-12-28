/*
 * How one repository's records relate, as the plane answers (GET /api/code-security/v1/assets/{assetId}/relationships,
 * nv_authority_pg::relationships): an `nv.relationships/1` document of nodes, edges, the bound each part was read to,
 * and what the store does not record. No DOM here.
 *
 * Read strictly: anything not in the form the plane writes makes the whole answer unreadable, so a graph is never
 * drawn from half an answer. A relation, a part or a reason the page has no words for is said as recorded, never
 * dropped.
 */
import type { Severity } from '../code-security/scan-model.ts';
import { SEVERITIES } from '../code-security/scan-model.ts';
import { nameFor, readable } from './record-text.ts';

export const SCHEMA = 'nv.relationships/1';
export const VIEW = 'code_security';
export const RELATION_NODE_KINDS = Object.freeze(['repository', 'connection', 'revision', 'scan', 'finding', 'decision', 'file', 'package', 'advisory', 'event'] as const);
export type RelationNodeKind = (typeof RELATION_NODE_KINDS)[number];
export const BASES = Object.freeze(['observed', 'verified', 'inferred'] as const);
export type Basis = (typeof BASES)[number];

export type Fact = string | number | boolean;
export interface RelationNode {
  readonly id: string; readonly kind: RelationNodeKind; readonly label: string; readonly state: string | null;
  readonly severity: Severity | null; readonly at: string | null; readonly facts: Readonly<Record<string, Fact>>;
}
/* The record that holds an edge: its table, its key there, and the API path that reads it. */
export interface Evidence { readonly record: string; readonly key: string; readonly path: string }
export interface RelationEdge {
  readonly id: string; readonly source: string; readonly target: string; readonly relation: string; readonly basis: Basis;
  readonly evidence: Evidence; readonly rule: string | null; readonly at: string | null;
}
export interface Bound { readonly part: string; readonly read: number; readonly cap: number; readonly truncated: boolean }
export interface UnknownPart { readonly part: string; readonly reason: string }
export interface Relationships {
  readonly assetId: string; readonly asOf: string; readonly nodes: readonly RelationNode[]; readonly edges: readonly RelationEdge[];
  readonly limits: readonly Bound[]; readonly unknown: readonly UnknownPart[];
}

export const relationshipsPath = (assetId: string): string => `/api/code-security/v1/assets/${encodeURIComponent(assetId)}/relationships`;

/* ---- Reading ---- */

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const oneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);
/* A time as the plane writes one, to the second in UTC: matches "2026-12-21T04:00:00Z"; refuses "2026-12-21T04:00:00.000Z".
   https://regex101.com/?flavor=javascript&regex=%5E%5Cd%7B4%7D-%5Cd%7B2%7D-%5Cd%7B2%7DT%5Cd%7B2%7D%3A%5Cd%7B2%7D%3A%5Cd%7B2%7DZ%24&testString=2026-12-21T04%3A00%3A00Z%0A2026-12-21T04%3A00%3A00.000Z */
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const isInstant = (value: unknown): value is string => typeof value === 'string' && INSTANT.test(value);
const orNull = <T>(value: unknown, test: (one: unknown) => one is T): value is T | null => value === null || test(value);
const isFact = (value: unknown): value is Fact => typeof value === 'string' || typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value));

function readNode(one: unknown): RelationNode | null {
  if (!isRecord(one) || !isRecord(one.facts)) return null;
  const { id, kind, label, state, severity, at } = one;
  if (!isText(id) || !oneOf(RELATION_NODE_KINDS, kind) || typeof label !== 'string' || !orNull(state, isText)) return null;
  if (!orNull(severity, (value): value is Severity => oneOf(SEVERITIES, value)) || !orNull(at, isInstant)) return null;
  const facts = Object.entries(one.facts);
  if (!facts.every(([, value]) => isFact(value))) return null;
  const said = facts.map(([name, value]) => [name, typeof value === 'string' ? readable(value) : value]);
  return { id, kind, label: nameFor(label), state, severity, at, facts: Object.fromEntries(said) as Record<string, Fact> };
}

/* An inferred edge states its rule; an observed or verified one has none. Its evidence is read through the API. */
function readEdge(one: unknown): RelationEdge | null {
  if (!isRecord(one) || !isRecord(one.evidence)) return null;
  const { id, source, target, relation, basis, rule, at } = one;
  const { record, key, path } = one.evidence;
  if (!isText(id) || !isText(source) || !isText(target) || !isText(relation) || !oneOf(BASES, basis) || !orNull(at, isInstant)) return null;
  if (!isText(record) || !isText(key) || !isText(path) || !path.startsWith('/api/')) return null;
  if (basis === 'inferred' ? !isText(rule) : rule !== null) return null;
  return { id, source, target, relation, basis, evidence: { record, key, path }, rule: basis === 'inferred' ? rule as string : null, at };
}

export function readBound(one: unknown): Bound | null {
  if (!isRecord(one) || !isText(one.part) || !isCount(one.read) || !isCount(one.cap) || typeof one.truncated !== 'boolean') return null;
  return { part: one.part, read: one.read, cap: one.cap, truncated: one.truncated };
}

const readUnknown = (one: unknown): UnknownPart | null => (isRecord(one) && isText(one.part) && isText(one.reason) ? { part: one.part, reason: one.reason } : null);

export const all = <T>(list: unknown, read: (one: unknown) => T | null): readonly T[] | null => {
  if (!Array.isArray(list)) return null;
  const read_ = list.map(read);
  return read_.every((one): one is T => one !== null) ? read_ : null;
};

/* The document, or null when any part of it is not what the plane writes: another schema or view, a node twice, or an edge to a node it does not hold. */
export function readRelationships(body: unknown): Relationships | null {
  if (!isRecord(body) || body.schema !== SCHEMA || body.view !== VIEW || !isText(body.assetId) || !isInstant(body.asOf)) return null;
  const nodes = all(body.nodes, readNode);
  const edges = all(body.edges, readEdge);
  const limits = all(body.limits, readBound);
  const unknown = all(body.unknown, readUnknown);
  if (!nodes || !edges || !limits || !unknown) return null;
  const ids = new Set(nodes.map(one => one.id));
  if (ids.size !== nodes.length || !edges.every(one => ids.has(one.source) && ids.has(one.target))) return null;
  return { assetId: body.assetId, asOf: body.asOf, nodes, edges, limits, unknown };
}

/* ---- Saying it ---- */

const words = (code: string): string => code.replaceAll('_', ' ');
const own = (table: Readonly<Record<string, string>>, key: string): string | undefined => (Object.hasOwn(table, key) ? table[key] : undefined);

/*
 * A relation in words, three ways: from the record it leaves ("Read" the commit), from the one it reaches ("Read by"
 * the scan), and between their two kinds, as a step of a path ("Scan read the commit"). None names the other end,
 * which is always said beside it.
 */
export interface RelationWords { readonly out: string; readonly back: string; readonly step: string }
const RELATIONS: Readonly<Record<string, RelationWords>> = Object.freeze({
  lists: { out: 'Lists', back: 'Listed by', step: 'lists' },
  scanned_by: { out: 'Scanned by', back: 'Scan of', step: 'was scanned by' },
  read: { out: 'Read', back: 'Read by', step: 'read' },
  found: { out: 'Found', back: 'Found by', step: 'found' },
  decided: { out: 'Decided as', back: 'Decision on', step: 'has' },
  names: { out: 'Names', back: 'Named by', step: 'names' },
  listed: { out: 'Listed', back: 'Listed by', step: 'listed' },
  matches: { out: 'Matches', back: 'Matched by', step: 'matches' },
  cites: { out: 'Cites', back: 'Cited by', step: 'cites' },
  about: { out: 'About', back: 'Recorded in', step: 'is about' },
  same_rule: { out: 'Same rule as', back: 'Same rule as', step: 'has the same rule as' },
  /* Neural's Security Assessments (assessment-graph.ts). */
  proven_by: { out: 'Proven by', back: 'Proof of', step: 'is proven by' },
  approved: { out: 'Read under', back: 'Policy of', step: 'is read under' },
  allows: { out: 'Allows', back: 'Allowed by', step: 'allows' },
  checked: { out: 'Checked by', back: 'Check of', step: 'is checked by' }
});
/* A relation the page has no words for is said by its name, whichever way it is read. */
export function relationWords(relation: string): RelationWords {
  const known = Object.hasOwn(RELATIONS, relation) ? RELATIONS[relation] : undefined;
  const said = `joined as "${words(relation)}"`;
  return known ?? { out: `Is ${said} to`, back: `Is ${said} from`, step: `is ${said} to` };
}

/* The record that holds a relation, by its table: what a reader would look at as its evidence. */
const RECORDS: Readonly<Record<string, string>> = Object.freeze({
  nv_asset_grants: 'the access verified with GitHub', nv_asset_repositories: 'the repository as GitHub listed it', nv_code_scans: 'the scan',
  nv_code_scan_findings: 'the scan\'s findings', nv_code_finding_decisions: 'the decision', nv_code_scan_components: 'the scan\'s package inventory',
  nv_code_scan_lookups: 'the advisory lookup', nv_asset_audit: 'the activity record',
  nv_code_scan_finding_advisories: 'the advisories the scan kept for the finding', nv_asset_sites: 'the site',
  nv_asset_site_policies: 'the monitoring policy', nv_asset_site_observations: 'the observation',
  /* An investigation's (investigation-model.ts). */
  nv_asset_advisories: 'the comparison of its packages with the feed', nv_assurance_claims: 'the earlier result', nv_assurance_records: 'the qualification record',
  nv_assurance_components: 'the parts that the record states', nv_assurance_needs: 'what the result is recorded to rest on', nv_assurance_changes: 'the answer about the result',
  nv_assurance_standings: 'the record of where the result stands', nv_workspace_advisories: 'what this workspace was told last of the advisory',
  nv_workspace_advisory_texts: 'what this workspace was told of it before'
});
export const recordWords = (record: string): string => own(RECORDS, record) ?? words(record);

const UNKNOWN: Readonly<Record<string, string>> = Object.freeze({
  'authority:no_verified_authority': 'No verified access covers this repository now, so what it holds today is not known: what is shown was recorded before.',
  'findings:no_succeeded_scan': 'No scan of it has succeeded, so its findings are not known.',
  'findings:newer_scan_unsuccessful': 'A newer scan of it did not succeed, so its findings and packages are those of an earlier scan.',
  'findings:coverage_incomplete': 'Its latest succeeded scan did not read the whole commit, so findings may be missing from what is shown.',
  'packages:no_succeeded_scan': 'No scan of it has succeeded, so its packages are not known.',
  'packages:inventory_not_published': 'Its latest succeeded scan published no package inventory, so its packages are not known.',
  'packages:inventory_truncated': 'The engine listed more packages than a scan keeps, so some of its packages are not known.',
  'advisories:not_looked_up': 'No advisory source was asked about its packages, so which advisories name them is not known.',
  'advisories:lookup_incomplete': 'Some of its packages were not looked up, or the answer for them was incomplete, so their advisories are not known.',
  'finding_packages:not_recorded': 'Which package a dependency finding is about is not recorded, so findings and packages are not joined.'
});
export const unknownText = (one: UnknownPart): string =>
  own(UNKNOWN, `${one.part}:${one.reason}`) ?? `The service did not record ${words(one.part)} (${words(one.reason)}).`;

const BOUNDS: Readonly<Record<string, (cap: number) => string>> = Object.freeze({
  scans: (cap: number) => `the newest ${cap} scans`,
  findings: (cap: number) => `the first ${cap} findings of its latest succeeded scan, most severe first`,
  packages: (cap: number) => `the first ${cap} packages, direct dependencies first`,
  advisories: (cap: number) => `${cap} links to advisories`,
  events: (cap: number) => `the newest ${cap} recorded events`
});
/* What a part that was cut holds, in words: "the newest 20 scans". */
export const boundText = (one: Bound): string => (Object.hasOwn(BOUNDS, one.part) ? (BOUNDS[one.part] as (cap: number) => string)(one.cap) : `${one.read} ${words(one.part)}`);
