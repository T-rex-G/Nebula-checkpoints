/*
 * Neural's Security Assessments experience (mission section 6, ADR-119): how this workspace's sites, the checks read
 * of each and what each check found relate. Built from the plane's sites alone (sites-model.ts); nothing is joined that
 * a site's record does not name, and nothing is inferred. No DOM here.
 *
 * A site is the hub. A site proven leads to each check read or tried of it, and each check to the findings it produced;
 * one whose reading is not what the site shows now keeps it, and says so and why. A site never proven is drawn as
 * pending and joined to nothing: no check is read for it. Every edge is observed: a field of one record names the
 * other. Ids are the kind and the record's own keys, so the same sites build the same graph every time.
 */
import type { Look } from '../assets/assets-model.ts';
import {
  CLASSES, SITES_PAGE, SITE_SEVERITIES, attemptText, classLabel, explainFinding, findingSummary, groupFindings, kindLabel as siteKindLabel, notCurrentText, severityLabel,
  severityLook, stateLabel, stateLook, unjudgedText
} from '../sites/sites-model.ts';
import type { CheckClass, Site, SiteSeverity } from '../sites/sites-model.ts';
import type { Columns, WorkspaceEdge } from './workspace-graph.ts';

/* Left to right as a reader follows a finding back to its site. */
export const ASSESSMENT_KINDS = Object.freeze(['site', 'check', 'finding'] as const);
export type AssessmentKind = (typeof ASSESSMENT_KINDS)[number];
const KIND_WORDS: Readonly<Record<AssessmentKind, { readonly one: string; readonly many: string }>> = Object.freeze({
  site: { one: 'Site', many: 'Sites' }, check: { one: 'Check', many: 'Checks' }, finding: { one: 'Finding', many: 'Findings' }
});
export const assessmentKindLabel = (kind: AssessmentKind, count = 1): string => (count === 1 ? KIND_WORDS[kind].one : KIND_WORDS[kind].many);
/* The map's columns, a site's checks and findings level with it, most severe first. */
export const ASSESSMENT_COLUMNS: Columns<AssessmentKind> = Object.freeze({ kinds: ASSESSMENT_KINDS, label: assessmentKindLabel, hub: 'site', severities: SITE_SEVERITIES });

export interface AssessmentNode {
  readonly id: string;
  readonly kind: AssessmentKind;
  /* What the map and the list print: a name or a finding's title, never an id. */
  readonly label: string;
  readonly detail: string;
  readonly look: Look;
  /* A finding's severity; null for a site or a check. */
  readonly severity: SiteSeverity | null;
  /* The site it is of. */
  readonly assetId: string;
  readonly at: string | null;
  /* A site not proven: drawn, and joined to nothing. */
  readonly pending: boolean;
  /* A check or a finding whose reading is not what the site shows now. */
  readonly old: boolean;
  readonly facts: readonly (readonly [string, string])[];
  /* The site in Domains & sites. */
  readonly to: string;
}
export interface AssessmentGraph { readonly nodes: readonly AssessmentNode[]; readonly edges: readonly WorkspaceEdge[] }

const READ: Look = Object.freeze({ tone: 'neutral', glyph: 'check' });
/* A check read and not judged in full: never the mark of one that found nothing. */
const UNJUDGED: Look = Object.freeze({ tone: 'warning', glyph: 'alert' });
const siteId = (assetId: string): string => `site:${assetId}`;
const checkId = (assetId: string, one: CheckClass): string => `check:${assetId}/${one}`;
const observed = (source: string, target: string, relation: string): WorkspaceEdge => ({ id: `${source}>${target}`, source, target, relation, basis: 'observed', rule: null });
const newest = (times: readonly string[]): string | null => [...times].sort().at(-1) ?? null;
const FINDING_WORDS = Object.freeze(['nothing found in what was read', '1 finding']);
const findingsText = (count: number): string => FINDING_WORDS[count] ?? `${count} findings`;

/* The graph the sites hold: each site, and for one proven, now or before, each check read of it and each finding of each check. */
export function buildAssessmentGraph(sites: readonly Site[]): AssessmentGraph {
  const nodes = new Map<string, AssessmentNode>();
  const edges: WorkspaceEdge[] = [];
  [...sites].sort((a, b) => a.target.localeCompare(b.target) || a.assetId.localeCompare(b.assetId)).forEach(site => {
    const to = `${SITES_PAGE}?site=${encodeURIComponent(site.assetId)}`;
    const pending = site.state !== 'verified' && site.state !== 'expired';
    const hub = siteId(site.assetId);
    nodes.set(hub, {
      id: hub, kind: 'site', label: site.target, look: stateLook(site.state), severity: null, assetId: site.assetId, at: site.verifiedAt, pending, old: false, to,
      detail: pending ? `${stateLabel(site.state)}: not linked, nothing is read` : `${siteKindLabel(site.kind)} · ${findingSummary(site)}`,
      facts: [['Kind', siteKindLabel(site.kind)], ['State', stateLabel(site.state)]]
    });
    if (pending) return;
    CLASSES.forEach(one => {
      const read = site.observations.filter(seen => seen.class === one);
      const findings = groupFindings(site.findings.filter(found => found.class === one)).flatMap(group => group.findings);
      const standing = site.checks.find(seen => seen.class === one);
      const tried = standing?.lastAttempt ?? null;
      /* A check allowed and never tried says nothing about the site, so nothing is drawn for it. */
      if (!read.length && !findings.length && !tried) return;
      const check = checkId(site.assetId, one);
      const worst = findings[0];
      const unjudged = site.unjudged.filter(seen => seen.class === one);
      const why = standing && !standing.current ? [['Not current', notCurrentText(standing)] as const] : [];
      const old = why.length > 0;
      const quiet = unjudged.length || old ? UNJUDGED : READ;
      const shown = read.length || findings.length ? `${findingsText(findings.length)}${unjudged.length ? ', not judged in full' : ''}${old ? ', not current' : ''}` : 'not read successfully';
      nodes.set(check, {
        id: check, kind: 'check', label: classLabel(one), look: worst ? severityLook(worst.severity) : quiet, severity: null, assetId: site.assetId, pending, old, to,
        at: newest(read.map(seen => seen.observedAt)), detail: `${site.target} · ${shown}`,
        facts: [['Site', site.target], ...why, ...(tried && tried.state !== 'recorded' ? [['Last try', attemptText(tried.state)] as const] : []),
          ...unjudged.map(seen => ['Not judged', unjudgedText(seen)] as const)]
      });
      edges.push(observed(hub, check, 'is read by'));
      findings.forEach(found => {
        const id = `finding:${site.assetId}/${found.findingId}`;
        /* One finding, once: the first groupFindings puts, the most severe and then the newest. */
        if (nodes.has(id)) return;
        nodes.set(id, {
          id, kind: 'finding', label: explainFinding(found.rule).title, detail: `${severityLabel(found.severity)} · ${site.target}${old ? ' · not current' : ''}`,
          look: severityLook(found.severity), severity: found.severity, assetId: site.assetId, at: found.observedAt, pending, old, to,
          facts: [['Check', classLabel(one)], ['Rule', found.rule], ...why]
        });
        edges.push(observed(check, id, 'found'));
      });
    });
  });
  return { nodes: [...nodes.values()], edges };
}

/* What a node is part of: what it hangs from, up to its site, and everything that hangs from it. */
export function assessmentFocus(edges: readonly WorkspaceEdge[], id: string): ReadonlySet<string> {
  const kept = new Set([id]);
  const climb = (from: string, up: boolean): void => edges.forEach(edge => {
    const [here, there] = up ? [edge.target, edge.source] : [edge.source, edge.target];
    if (here !== from || kept.has(there)) return;
    kept.add(there);
    climb(there, up);
  });
  climb(id, true);
  climb(id, false);
  return kept;
}
