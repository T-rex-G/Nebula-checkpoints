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
  return { id, kind, label, state, severity, at, facts: Object.fromEntries(facts) as Record<string, Fact> };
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

function readBound(one: unknown): Bound | null {
  if (!isRecord(one) || !isText(one.part) || !isCount(one.read) || !isCount(one.cap) || typeof one.truncated !== 'boolean') return null;
  return { part: one.part, read: one.read, cap: one.cap, truncated: one.truncated };
}

const readUnknown = (one: unknown): UnknownPart | null => (isRecord(one) && isText(one.part) && isText(one.reason) ? { part: one.part, reason: one.reason } : null);

const all = <T>(list: unknown, read: (one: unknown) => T | null): readonly T[] | null => {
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

/* Each relation read source to target: "Scan found finding". */
const RELATIONS: Readonly<Record<string, string>> = Object.freeze({
  lists: 'lists', scanned_by: 'was scanned by', read: 'read the commit', found: 'found', decided: 'was decided', names: 'names the file',
  listed: 'listed the package', matches: 'matches the advisory', cites: 'cites the advisory', about: 'is about', same_rule: 'has the same rule as'
});
export const relationWords = (relation: string): string => own(RELATIONS, relation) ?? words(relation);

const UNKNOWN: Readonly<Record<string, string>> = Object.freeze({
  'authority:no_verified_authority': 'No verified access covers this repository now, so what it holds today is not known: what is shown was recorded before.',
  'findings:no_succeeded_scan': 'No scan of it has succeeded, so its findings are not known.',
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
