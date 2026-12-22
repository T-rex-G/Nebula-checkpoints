/*
 * Neural's Security Assessments experience (mission section 6, ADR-119): how this workspace's sites, the proof and the
 * policy each is read under, the checks of each and what each check found relate. Built from the plane's sites alone
 * (sites-model.ts); nothing is joined that a site's record does not name, and nothing is inferred. No DOM here.
 *
 * A site is the hub. A site proven leads to its proof, to its monitoring policy if one was approved, and to each check
 * read or tried of it; the policy leads to each check it allows now, and each check to the findings it produced. A check
 * allowed and never read is drawn as that, joined to its policy alone, so a gap is never taken for a clean result; one
 * whose reading is not what the site shows now keeps it, and says so and why. A site never proven is drawn as pending
 * and joined to nothing: no check is read for it. A site is joined to its proof by the verification itself; every other
 * edge is observed: a field of one record names the other. Nothing here is joined to a repository: control of a name
 * says nothing about who may read code. Ids are the kind and the record's own keys, so the same sites build the same
 * graph every time.
 */
import type { Look } from '../assets/assets-model.ts';
import {
  CLASSES, SITES_PAGE, SITES_PATH, SITE_SEVERITIES, attemptText, classLabel, evidenceText, explainFinding, findingSummary, groupFindings, intervalText, isRead,
  kindLabel as siteKindLabel, methodLabel, notCurrentText, severityLabel, severityLook, stateLabel, stateLook, termsText, unjudgedText
} from '../sites/sites-model.ts';
import type { Check, CheckClass, Site, SiteFinding, SitePolicy, SiteSeverity } from '../sites/sites-model.ts';
import type { Evidence } from './relationships-model.ts';
import type { Columns, NodeFact, WorkspaceEdge } from './workspace-graph.ts';

/* Left to right as a reader follows a finding back to its site. */
export const ASSESSMENT_KINDS = Object.freeze(['site', 'proof', 'policy', 'check', 'finding'] as const);
export type AssessmentKind = (typeof ASSESSMENT_KINDS)[number];
const KIND_WORDS: Readonly<Record<AssessmentKind, { readonly one: string; readonly many: string }>> = Object.freeze({
  site: { one: 'Site', many: 'Sites' }, proof: { one: 'Proof', many: 'Proofs' }, policy: { one: 'Policy', many: 'Policies' },
  check: { one: 'Check', many: 'Checks' }, finding: { one: 'Finding', many: 'Findings' }
});
export const assessmentKindLabel = (kind: AssessmentKind, count = 1): string => (count === 1 ? KIND_WORDS[kind].one : KIND_WORDS[kind].many);
/* The map's columns, a site's checks and findings level with it, most severe first. */
export const ASSESSMENT_COLUMNS: Columns<AssessmentKind> = Object.freeze({ kinds: ASSESSMENT_KINDS, label: assessmentKindLabel, hub: 'site', severities: SITE_SEVERITIES });

/* Whether a check's last reading, and each finding of it, is what the site shows now; is not; or was never made. */
export const READINGS = Object.freeze(['current', 'old', 'unread'] as const);
export type Reading = (typeof READINGS)[number];
const READING_LABELS: Readonly<Record<Reading, string>> = Object.freeze({ current: 'Current', old: 'Not current', unread: 'Not read yet' });
export const readingLabel = (reading: Reading): string => READING_LABELS[reading];

export interface AssessmentNode {
  readonly id: string;
  readonly kind: AssessmentKind;
  /* What the map and the list print: a name or a finding's title, never an id. */
  readonly label: string;
  readonly detail: string;
  readonly look: Look;
  /* A finding's severity; null for any other kind. */
  readonly severity: SiteSeverity | null;
  /* The site it is of. */
  readonly assetId: string;
  readonly at: string | null;
  /* A site not proven: drawn, and joined to nothing. */
  readonly pending: boolean;
  /* Of a check or a finding: which check, and how its reading stands. Null for any other kind. */
  readonly check: CheckClass | null;
  readonly reading: Reading | null;
  readonly facts: readonly NodeFact[];
  /* Its identifiers, for the detail's copy affordance only. */
  readonly ids: readonly (readonly [string, string])[];
  /* The site in Domains & sites. */
  readonly to: string;
}
export interface AssessmentGraph { readonly nodes: readonly AssessmentNode[]; readonly edges: readonly WorkspaceEdge[] }

const NEUTRAL: Look = Object.freeze({ tone: 'neutral', glyph: 'check' });
const PROVEN: Look = Object.freeze({ tone: 'good', glyph: 'check' });
const ENDED: Look = Object.freeze({ tone: 'serious', glyph: 'alert' });
const UNREAD: Look = Object.freeze({ tone: 'pending', glyph: 'ring' });
/* A check read and not judged in full: never the mark of one that found nothing. */
const UNJUDGED: Look = Object.freeze({ tone: 'warning', glyph: 'alert' });
const siteId = (assetId: string): string => `site:${assetId}`;
const checkId = (assetId: string, one: CheckClass): string => `check:${assetId}/${one}`;
const evidence = (record: string, key: string): Evidence => ({ record, key, path: SITES_PATH });
const observed = (source: string, target: string, relation: string, held: Evidence, at: string | null): WorkspaceEdge =>
  ({ id: `${source}>${target}`, source, target, relation, basis: 'observed', rule: null, evidence: held, at });
const newest = (times: readonly string[]): string | null => [...times].sort().at(-1) ?? null;
const FINDING_WORDS = Object.freeze(['nothing found in what was read', '1 finding']);
const findingsText = (count: number): string => FINDING_WORDS[count] ?? `${count} findings`;
const PROOF_ENDED: Pick<Check, 'reason'> = Object.freeze({ reason: 'proof_ended' });

/* What a site says of itself beyond its name; that its reads are stopped is said, so the checks below are not taken for watched. */
function siteFacts(site: Site): readonly NodeFact[] {
  const facts: NodeFact[] = [['Kind', siteKindLabel(site.kind)], ['State', stateLabel(site.state)], ['Registered', site.registeredAt, 'time']];
  if (site.suspended) facts.push(['Reads', 'Suspended by the operator of this deployment']);
  else if (!isRead(site)) facts.push(['Reads', 'None: this deployment does not read this site']);
  return facts;
}

function proofNode(site: Site, base: Pick<AssessmentNode, 'assetId' | 'to'>): AssessmentNode {
  const ended = site.state === 'expired';
  const proven = site.provenAt ?? site.verifiedAt;
  const facts: NodeFact[] = [];
  if (proven) facts.push(['Proven', proven, 'time']);
  if (site.verifiedAt && site.verifiedAt !== proven) facts.push(['Found still published', site.verifiedAt, 'time']);
  if (site.verifiedUntil) facts.push([ended ? 'Ended' : 'Ends', site.verifiedUntil, 'time']);
  return {
    ...base, id: `proof:${site.assetId}`, kind: 'proof', label: site.verifiedMethod ? methodLabel(site.verifiedMethod) : 'Proof of control',
    detail: `${site.target} · ${ended ? 'control was proven, and the proof has ended' : 'control is proven'}`, look: ended ? ENDED : PROVEN, severity: null, at: proven,
    pending: false, check: null, reading: null, facts, ids: []
  };
}

function policyNode(site: Site, policy: SitePolicy, base: Pick<AssessmentNode, 'assetId' | 'to'>): AssessmentNode {
  return {
    ...base, id: `policy:${site.assetId}`, kind: 'policy', label: 'Monitoring policy',
    detail: `${site.target} · ${policy.expired ? 'ended, so nothing is read' : `each check at most ${intervalText(policy.intervalSeconds)}`}`, look: policy.expired ? ENDED : NEUTRAL,
    severity: null, at: policy.approvedAt, pending: false, check: null, reading: null,
    facts: [['Terms', termsText(policy)], ['Approved', policy.approvedAt, 'time'], [policy.expired ? 'Ended' : 'Ends', policy.expiresAt, 'time']], ids: [['Policy', policy.policyId]]
  };
}

/* Why a check the policy allows was never read, in the order a reader could do something about it. */
function unreadText(site: Site, one: CheckClass): string {
  if (site.state === 'expired') return 'not read before the proof ended';
  if (site.suspended) return 'not read yet, and reads are suspended';
  return site.reads.includes(one) ? 'not read yet' : 'not read by this deployment';
}

/* A finding with what it means and what to do, so it can be judged where it stands. */
function findingNode(site: Site, found: SiteFinding, reading: Reading, why: readonly NodeFact[], base: Pick<AssessmentNode, 'assetId' | 'to'>): AssessmentNode {
  const explained = explainFinding(found.rule);
  const shown = evidenceText(found.evidence);
  return {
    ...base, id: `finding:${site.assetId}/${found.findingId}`, kind: 'finding', label: explained.title,
    detail: `${severityLabel(found.severity)} · ${site.target}${reading === 'old' ? ' · not current' : ''}`, look: severityLook(found.severity), severity: found.severity,
    at: found.observedAt, pending: false, check: found.class, reading,
    facts: [['Why it matters', explained.why], ['What to do', explained.fix], ...(shown ? [['Evidence', shown] as const] : []), ['Check', classLabel(found.class)],
      ['Rule', found.rule, 'code'], ...why],
    ids: [['Observation', found.observationId]]
  };
}

/* The graph the sites hold: each site, and for one proven, now or before, its proof, its policy, each check of it and each finding of each check. */
export function buildAssessmentGraph(sites: readonly Site[]): AssessmentGraph {
  const nodes = new Map<string, AssessmentNode>();
  const edges: WorkspaceEdge[] = [];
  [...sites].sort((a, b) => a.target.localeCompare(b.target) || a.assetId.localeCompare(b.assetId)).forEach(site => {
    const base = { assetId: site.assetId, to: `${SITES_PAGE}?site=${encodeURIComponent(site.assetId)}` };
    const pending = site.state !== 'verified' && site.state !== 'expired';
    const hub = siteId(site.assetId);
    nodes.set(hub, {
      ...base, id: hub, kind: 'site', label: site.target, look: stateLook(site.state), severity: null, at: site.registeredAt, pending, check: null, reading: null,
      detail: pending ? `${stateLabel(site.state)}: not linked, nothing is read` : `${siteKindLabel(site.kind)} · ${findingSummary(site)}`,
      facts: siteFacts(site), ids: [['Site', site.assetId]]
    });
    if (pending) return;
    const proof = proofNode(site, base);
    nodes.set(proof.id, proof);
    edges.push({ ...observed(hub, proof.id, 'proven_by', evidence('nv_asset_sites', site.assetId), proof.at), basis: 'verified' });
    const { policy } = site;
    const terms = policy ? policyNode(site, policy, base) : null;
    if (policy && terms) {
      nodes.set(terms.id, terms);
      edges.push(observed(hub, terms.id, 'approved', evidence('nv_asset_site_policies', policy.policyId), policy.approvedAt));
    }
    CLASSES.forEach(one => {
      const read = site.observations.filter(seen => seen.class === one);
      const findings = groupFindings(site.findings.filter(found => found.class === one)).flatMap(group => group.findings);
      const standing = site.checks.find(seen => seen.class === one);
      const tried = standing?.lastAttempt ?? null;
      const allowed = policy !== null && !policy.expired && policy.classes.includes(one);
      const never = !read.length && !findings.length && !tried;
      if (never && !allowed) return;
      const check = checkId(site.assetId, one);
      const worst = findings[0];
      const unjudged = site.unjudged.filter(seen => seen.class === one);
      const notNow = site.state === 'expired' ? PROOF_ENDED : null;
      const stale = standing && !standing.current ? standing : notNow;
      const why: readonly NodeFact[] = stale && !never ? [['Not current', notCurrentText(stale as Check)]] : [];
      const old = why.length > 0;
      const onceRead: Reading = old ? 'old' : 'current';
      const reading: Reading = never ? 'unread' : onceRead;
      const quiet = unjudged.length || old ? UNJUDGED : NEUTRAL;
      const readLook = worst ? severityLook(worst.severity) : quiet;
      const shown = read.length || findings.length ? `${findingsText(findings.length)}${unjudged.length ? ', not judged in full' : ''}${old ? ', not current' : ''}` : 'not read successfully';
      const last = read[0]?.observationId ?? findings[0]?.observationId ?? tried?.observationId;
      nodes.set(check, {
        ...base, id: check, kind: 'check', label: classLabel(one), look: never ? UNREAD : readLook, severity: null, pending, check: one, reading,
        at: newest(read.map(seen => seen.observedAt)), detail: `${site.target} · ${never ? unreadText(site, one) : shown}`,
        facts: [['Site', site.target], ...why, ...(tried && tried.state !== 'recorded' ? [['Last try', attemptText(tried.state)] as const] : []),
          ...unjudged.map(seen => ['Not judged', unjudgedText(seen)] as const)],
        ids: last ? [['Observation', last]] : []
      });
      if (last) edges.push(observed(hub, check, 'checked', evidence('nv_asset_site_observations', last), newest(read.map(seen => seen.observedAt))));
      if (allowed && terms) edges.push(observed(terms.id, check, 'allows', evidence('nv_asset_site_policies', policy.policyId), policy.approvedAt));
      findings.forEach(found => {
        const node = findingNode(site, found, reading, why, base);
        /* One finding, once: the first groupFindings puts, the most severe and then the newest. */
        if (nodes.has(node.id)) return;
        nodes.set(node.id, node);
        edges.push(observed(check, node.id, 'found', evidence('nv_asset_site_observations', found.observationId), found.observedAt));
      });
    });
  });
  return { nodes: [...nodes.values()], edges };
}

/* ---- Narrowing ---- */

export interface AssessmentFilters { readonly severity: SiteSeverity | 'all'; readonly check: CheckClass | 'all'; readonly reading: Reading | 'all' }
export const NO_ASSESSMENT_FILTERS: AssessmentFilters = Object.freeze({ severity: 'all', check: 'all', reading: 'all' });
export const assessmentFiltersSet = (filters: AssessmentFilters): number => (['severity', 'check', 'reading'] as const).filter(key => filters[key] !== 'all').length;

/* The records the filters let through and what each hangs from: a severity keeps its findings, a check or a reading its checks and theirs. */
export function visibleAssessment(graph: AssessmentGraph, filters: AssessmentFilters): AssessmentGraph {
  if (!assessmentFiltersSet(filters)) return graph;
  const wanted = graph.nodes.filter(node => (node.kind === 'finding' || (node.kind === 'check' && filters.severity === 'all'))
    && (filters.severity === 'all' || node.severity === filters.severity) && (filters.check === 'all' || node.check === filters.check)
    && (filters.reading === 'all' || node.reading === filters.reading));
  const kept = new Set(wanted.flatMap(node => [...hangsFrom(graph.edges, node.id)]));
  return { nodes: graph.nodes.filter(node => kept.has(node.id)), edges: graph.edges.filter(edge => kept.has(edge.source) && kept.has(edge.target)) };
}

/* A node and everything its edges lead to one way: up to its site, or down to what hangs from it. */
function reach(edges: readonly WorkspaceEdge[], id: string, up: boolean): ReadonlySet<string> {
  const kept = new Set([id]);
  const walk = (from: string): void => edges.forEach(edge => {
    const [here, there] = up ? [edge.target, edge.source] : [edge.source, edge.target];
    if (here !== from || kept.has(there)) return;
    kept.add(there);
    walk(there);
  });
  walk(id);
  return kept;
}
const hangsFrom = (edges: readonly WorkspaceEdge[], id: string): ReadonlySet<string> => reach(edges, id, true);
/* What a node is part of: what it hangs from, up to its site, and everything that hangs from it. */
export const assessmentFocus = (edges: readonly WorkspaceEdge[], id: string): ReadonlySet<string> => new Set([...reach(edges, id, true), ...reach(edges, id, false)]);
