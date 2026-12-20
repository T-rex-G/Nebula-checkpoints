/*
 * The workspace's findings as they stand (NX-6): each scanned asset's latest
 * findings with their evidence, history and the owner's decision, read as
 * the control plane writes them (native/crates/nv-authority-pg/src/findings.rs),
 * filtered and counted for the page, and exported. No DOM here.
 *
 * Counting is always against a denominator the answer gives: findings over
 * the assets that have a finished scan, never over assets that were not
 * scanned. A finding the latest scan did not see over incomplete coverage is
 * "not seen", never "fixed". An accepted risk past its day is open again.
 *
 * Exports are built from the same reading: SARIF 2.1.0 for code-scanning
 * tools, CSV for spreadsheets, JSON for evidence. Each names the engine and
 * ruleset the findings were published under and carries no source text,
 * because the answer holds none.
 */
import type { Finding, Severity } from './scan-model.ts';
import { SEVERITIES, categoryLabel, locationOf, severityLabel } from './scan-model.ts';

export const FINDINGS_PATH = '/api/code-security/v1/findings';
export const findingsPath = (assetId?: string): string => (assetId ? `${FINDINGS_PATH}?assetId=${encodeURIComponent(assetId)}` : FINDINGS_PATH);
export const decisionsPath = (assetId: string, findingId: string): string =>
  `/api/code-security/v1/assets/${encodeURIComponent(assetId)}/findings/${encodeURIComponent(findingId)}/decisions`;

/* ---- Evidence, version 1 ------------------------------------------------------- */

export const EVIDENCE_KINDS = Object.freeze(['fact', 'pattern', 'traced', 'surface'] as const);
export type EvidenceKind = (typeof EVIDENCE_KINDS)[number];
const STEP_ROLES = Object.freeze(['entrypoint', 'propagation', 'sink'] as const);
export type StepRole = (typeof STEP_ROLES)[number];

export interface TraceStep { readonly path: string; readonly line: number; readonly role: StepRole; readonly note: string }
export interface Reach { readonly method: string; readonly route: string | null; readonly auth: string; readonly framework: string | null }
export interface Standards {
  readonly cwe: string; readonly cweName: string | null; readonly owasp: string | null; readonly owaspName: string | null; readonly top25: number | null;
}
export interface Evidence {
  readonly kind: EvidenceKind;
  readonly trace: readonly TraceStep[];
  readonly traceTruncated: boolean;
  readonly reach: Reach | null;
  readonly origin: string | null;
  readonly blocker: string | null;
  readonly check: string | null;
  readonly standards: Standards | null;
  readonly subject: Readonly<Record<string, string | boolean>> | null;
}

/* ---- The standing --------------------------------------------------------------- */

export const DISPOSITIONS = Object.freeze(['open', 'accepted_risk', 'false_positive'] as const);
export type DispositionState = (typeof DISPOSITIONS)[number];
export const TRENDS = Object.freeze(['new', 'persisting', 'first_scan'] as const);
export type Trend = (typeof TRENDS)[number];

export interface Disposition {
  readonly state: DispositionState; readonly reason: string; readonly expiresAt: string | null; readonly decidedAt: string; readonly lapsed: boolean;
}

export interface Tracked extends Finding {
  readonly evidence: Evidence | null;
  readonly assetId: string;
  readonly fullName: string;
  readonly scanId: string;
  readonly commit: string;
  readonly engineVersion: string;
  readonly ruleset: string;
  readonly firstSeen: string;
  readonly occurrences: number;
  readonly trend: Trend;
  readonly disposition: Disposition | null;
}

export interface Resolved {
  readonly findingId: string; readonly ruleId: string; readonly severity: Severity; readonly title: string; readonly path: string | null;
  readonly assetId: string; readonly fullName: string; readonly lastSeen: string; readonly latestComplete: boolean;
}

export interface Standing {
  readonly tracked: readonly Tracked[];
  readonly resolved: readonly Resolved[];
  readonly assetsScanned: number;
  /* The service returns at most its first 5,000 findings (most severe first) and 1,000 resolved: these say it stopped there. */
  readonly trackedTruncated: boolean;
  readonly resolvedTruncated: boolean;
}

export interface Decision {
  readonly decisionId: string; readonly assetId: string; readonly findingId: string; readonly disposition: DispositionState;
  readonly reason: string; readonly expiresAt: string | null; readonly decidedAt: string; readonly byYou: boolean;
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const oneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);
const textOrNull = (value: unknown): string | null => (isText(value) ? value : null);

function readStep(one: unknown): TraceStep | null {
  if (!isRecord(one) || !isText(one.path) || !isCount(one.line) || one.line < 1 || !oneOf(STEP_ROLES, one.role)) return null;
  return { path: one.path, line: one.line, role: one.role, note: typeof one.note === 'string' ? one.note : '' };
}

/* Evidence as the plane checked it, or null: absent (published before 041) or not of version 1. */
export function readEvidence(one: unknown): Evidence | null {
  if (!isRecord(one) || one.v !== 1 || !oneOf(EVIDENCE_KINDS, one.kind)) return null;
  const trace = Array.isArray(one.trace) ? one.trace.map(readStep) : [];
  if (!trace.every((step): step is TraceStep => step !== null)) return null;
  const reach = isRecord(one.reach) && isText(one.reach.method) && isText(one.reach.auth)
    ? { method: one.reach.method, route: textOrNull(one.reach.route), auth: one.reach.auth, framework: textOrNull(one.reach.framework) }
    : null;
  const standards = isRecord(one.standards) && isText(one.standards.cwe)
    ? {
      cwe: one.standards.cwe, cweName: textOrNull(one.standards.cweName), owasp: textOrNull(one.standards.owasp),
      owaspName: textOrNull(one.standards.owaspName), top25: isCount(one.standards.top25) ? one.standards.top25 : null
    }
    : null;
  const subject = isRecord(one.subject)
    ? Object.fromEntries(Object.entries(one.subject).filter(([, value]) => typeof value === 'string' || typeof value === 'boolean')) as Record<string, string | boolean>
    : null;
  return {
    kind: one.kind, trace, traceTruncated: one.traceTruncated === true, reach, origin: textOrNull(one.origin),
    blocker: textOrNull(one.blocker), check: textOrNull(one.check), standards, subject
  };
}

function readDisposition(one: unknown): Disposition | null | undefined {
  if (one === null || one === undefined) return null;
  if (!isRecord(one) || !oneOf(DISPOSITIONS, one.state) || typeof one.reason !== 'string' || !isText(one.decidedAt) || typeof one.lapsed !== 'boolean') return undefined;
  return { state: one.state, reason: one.reason, expiresAt: textOrNull(one.expiresAt), decidedAt: one.decidedAt, lapsed: one.lapsed };
}

function readTracked(one: unknown): Tracked | null {
  if (!isRecord(one)) return null;
  const { findingId, ruleId, category, severity, verdict, title, why, fix, path, line } = one;
  if (!isText(findingId) || !isText(ruleId) || typeof category !== 'string' || !oneOf(SEVERITIES, severity) || typeof verdict !== 'string') return null;
  if (!isText(title) || typeof why !== 'string' || typeof fix !== 'string') return null;
  if (!(path === null || path === undefined || isText(path)) || !(line === null || line === undefined || (isCount(line) && line > 0))) return null;
  const { assetId, fullName, scanId, commit, engineVersion, ruleset, firstSeen, occurrences, trend } = one;
  if (!isText(assetId) || !isText(fullName) || !isText(scanId) || !isText(commit) || !isText(engineVersion) || !isText(ruleset)) return null;
  if (!isText(firstSeen) || !isCount(occurrences) || !oneOf(TRENDS, trend)) return null;
  const disposition = readDisposition(one.disposition);
  if (disposition === undefined) return null;
  return {
    findingId, ruleId, category, severity, verdict, title, why, fix, path: path ?? null, line: line ?? null,
    evidence: readEvidence(one.evidence), assetId, fullName, scanId, commit, engineVersion, ruleset, firstSeen, occurrences, trend, disposition
  };
}

function readResolved(one: unknown): Resolved | null {
  if (!isRecord(one)) return null;
  const { findingId, ruleId, severity, title, path, assetId, fullName, lastSeen, latestComplete } = one;
  if (!isText(findingId) || !isText(ruleId) || !oneOf(SEVERITIES, severity) || !isText(title) || !(path === null || isText(path))) return null;
  if (!isText(assetId) || !isText(fullName) || !isText(lastSeen) || typeof latestComplete !== 'boolean') return null;
  return { findingId, ruleId, severity, title, path, assetId, fullName, lastSeen, latestComplete };
}

/* The standing, or null when any part of the answer is not what the service writes: a partial answer is never shown as a whole one. */
export function readStanding(body: unknown): Standing | null {
  if (!isRecord(body) || !Array.isArray(body.tracked) || !Array.isArray(body.resolved) || !isCount(body.assetsScanned)) return null;
  const tracked = body.tracked.map(readTracked);
  const resolved = body.resolved.map(readResolved);
  if (!tracked.every((one): one is Tracked => one !== null) || !resolved.every((one): one is Resolved => one !== null)) return null;
  if (typeof body.trackedTruncated !== 'boolean' || typeof body.resolvedTruncated !== 'boolean') return null;
  return { tracked, resolved, assetsScanned: body.assetsScanned, trackedTruncated: body.trackedTruncated, resolvedTruncated: body.resolvedTruncated };
}

function readDecision(one: unknown): Decision | null {
  if (!isRecord(one) || !isText(one.decisionId) || !isText(one.assetId) || !isText(one.findingId) || !oneOf(DISPOSITIONS, one.disposition)) return null;
  if (typeof one.reason !== 'string' || !isText(one.decidedAt) || typeof one.byYou !== 'boolean') return null;
  return {
    decisionId: one.decisionId, assetId: one.assetId, findingId: one.findingId, disposition: one.disposition, reason: one.reason,
    expiresAt: textOrNull(one.expiresAt), decidedAt: one.decidedAt, byYou: one.byYou
  };
}

export function readDecisions(body: unknown): readonly Decision[] | null {
  if (!isRecord(body) || !Array.isArray(body.decisions)) return null;
  const read = body.decisions.map(readDecision);
  return read.every((one): one is Decision => one !== null) ? read : null;
}

export function readDecided(body: unknown): Decision | null {
  return isRecord(body) ? readDecision(body.decision) : null;
}

/* ---- Status, filters and counts ---------------------------------------------------- */

/* Where a finding stands: an accepted risk past its day is open again. */
export type Status = DispositionState;
export function statusOf(finding: Tracked): Status {
  if (!finding.disposition || finding.disposition.lapsed) return 'open';
  return finding.disposition.state;
}

const STATUS_LABELS: Readonly<Record<Status, string>> = Object.freeze({ open: 'Open', accepted_risk: 'Accepted risk', false_positive: 'False positive' });
export const statusLabel = (status: Status): string => STATUS_LABELS[status];
const TREND_LABELS: Readonly<Record<Trend, string>> = Object.freeze({ new: 'New', persisting: 'Persisting', first_scan: 'First scan' });
export const trendLabel = (trend: Trend): string => TREND_LABELS[trend];

/* How a finding was reached, in a sentence a reader can weigh. */
const KIND_SENTENCES: Readonly<Record<EvidenceKind, string>> = Object.freeze({
  fact: 'A fact the file states: the rule matched what is written there.',
  pattern: 'A pattern: the code has the shape of the weakness. No flow into it was traced.',
  traced: 'A traced flow: input was followed from where it enters to where it is used.',
  surface: 'An endpoint: the surface map found a route and how it is guarded.'
});
export const kindSentence = (kind: EvidenceKind): string => KIND_SENTENCES[kind];
const ROLE_LABELS: Readonly<Record<StepRole, string>> = Object.freeze({ entrypoint: 'Enters', propagation: 'Passes', sink: 'Used' });
export const roleLabel = (role: StepRole): string => ROLE_LABELS[role];
const AUTH_LABELS: Readonly<Record<string, string>> = Object.freeze({
  guarded: 'Guarded', open: 'No guard found', unknown: 'Guard not determined', platform: 'Guarded by the platform'
});
export const authLabel = (auth: string): string => AUTH_LABELS[auth] ?? auth;

/* A CWE's page at MITRE, or null when the id is not one. */
export function cweUrl(cwe: string): string | null {
  /* A CWE id: matches "CWE-89", refuses "CWE89" and "CWE-123456".
     https://regex101.com/?flavor=javascript&regex=%5ECWE-%28%5Cd%7B1%2C5%7D%29%24&testString=CWE-89%0ACWE89%0ACWE-123456 */
  const number = /^CWE-(\d{1,5})$/.exec(cwe)?.[1];
  return number ? `https://cwe.mitre.org/data/definitions/${number}.html` : null;
}

export interface Filters {
  readonly query: string;
  readonly severity: Severity | 'all';
  readonly status: Status | 'all';
  readonly trend: Trend | 'all';
  readonly assetId: string | 'all';
  readonly category: string | 'all';
}
export const NO_FILTERS: Filters = Object.freeze({ query: '', severity: 'all', status: 'open', trend: 'all', assetId: 'all', category: 'all' });

/* The findings the filters let through, in the service's order (most severe first). */
export function filterFindings(findings: readonly Tracked[], filters: Filters): readonly Tracked[] {
  /* Words split on runs of white space: "sql  injection" is two words; "sql" is one.
     https://regex101.com/?flavor=javascript&regex=%5Cs%2B&testString=sql%20%20injection%0Asql */
  const words = filters.query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return findings.filter(one => (filters.severity === 'all' || one.severity === filters.severity)
    && (filters.status === 'all' || statusOf(one) === filters.status)
    && (filters.trend === 'all' || one.trend === filters.trend)
    && (filters.assetId === 'all' || one.assetId === filters.assetId)
    && (filters.category === 'all' || one.category === filters.category)
    && words.every(word => [one.title, one.ruleId, one.path ?? '', one.fullName, one.evidence?.standards?.cwe ?? '', one.evidence?.standards?.owasp ?? '']
      .some(field => field.toLowerCase().includes(word))));
}

/* The choices a filter offers: what the findings hold, so no choice leads to nothing by construction. */
export function assetChoices(findings: readonly Tracked[]): readonly { readonly assetId: string; readonly fullName: string }[] {
  const seen = new Map<string, string>();
  findings.forEach(one => seen.set(one.assetId, one.fullName));
  return [...seen].map(([assetId, fullName]) => ({ assetId, fullName })).sort((a, b) => a.fullName.localeCompare(b.fullName));
}
export function categoryChoices(findings: readonly Tracked[]): readonly { readonly category: string; readonly label: string }[] {
  return [...new Set(findings.map(one => one.category))].map(category => ({ category, label: categoryLabel(category) }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

export interface Summary {
  readonly assetsScanned: number;
  readonly open: number;
  readonly openBySeverity: Readonly<Record<Severity, number>>;
  readonly newOpen: number;
  readonly accepted: number;
  readonly falsePositive: number;
  readonly lapsed: number;
  readonly notSeen: number;
  readonly resolved: number;
}

/* The numbers the pages lead with, each counted over the standing it came from. */
export function summarise(standing: Standing): Summary {
  const open = standing.tracked.filter(one => statusOf(one) === 'open');
  const bySeverity = Object.fromEntries(SEVERITIES.map(severity => [severity, open.filter(one => one.severity === severity).length])) as Record<Severity, number>;
  return {
    assetsScanned: standing.assetsScanned,
    open: open.length,
    openBySeverity: bySeverity,
    newOpen: open.filter(one => one.trend === 'new').length,
    accepted: standing.tracked.filter(one => statusOf(one) === 'accepted_risk').length,
    falsePositive: standing.tracked.filter(one => statusOf(one) === 'false_positive').length,
    lapsed: standing.tracked.filter(one => one.disposition?.lapsed === true).length,
    notSeen: standing.resolved.filter(one => !one.latestComplete).length,
    resolved: standing.resolved.filter(one => one.latestComplete).length
  };
}

/*
 * Open findings that a scan before could have seen, so whether each is new can be said of it. A first scan's findings
 * are first sightings, compared with nothing: counted as not new, they would claim a comparison that was never made.
 */
export const comparableOpen = (standing: Standing): number =>
  standing.tracked.filter(one => statusOf(one) === 'open' && one.trend !== 'first_scan').length;

export interface SplitPart { readonly severity: Severity; readonly count: number }

/*
 * What is open, split by severity, most severe first, with no part for a severity that has none: the parts sum to
 * the open count, because every finding read has one of the three severities. Null when nothing is open, so a bar
 * is never drawn for nothing.
 */
export function severitySplit(summary: Summary): readonly SplitPart[] | null {
  if (summary.open === 0) return null;
  return SEVERITIES.map(severity => ({ severity, count: summary.openBySeverity[severity] })).filter(part => part.count > 0);
}

/* ---- Decisions ------------------------------------------------------------------- */

export const REASON_MAX = 1000;
export const ACCEPT_MAX_DAYS = 366;
const DAY_MS = 86_400_000;
/* A day as the plane takes it: matches "2027-01-31", refuses "2027-1-31".
   https://regex101.com/?flavor=javascript&regex=%5E%5Cd%7B4%7D-%5Cd%7B2%7D-%5Cd%7B2%7D%24&testString=2027-01-31%0A2027-1-31 */
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const DAY_LENGTH = 'YYYY-MM-DD'.length;
export const dayAfter = (today: Date, days: number): string => new Date(today.getTime() + days * DAY_MS).toISOString().slice(0, DAY_LENGTH);

export interface DecisionRequest {
  readonly disposition: DispositionState;
  readonly reason: string;
  readonly expiresOn: string;
}

/* A reason as it is sent: one paragraph, every run of white space (line breaks included) a single space:
   "two\n  lines" is sent as "two lines"; "one" has no run to collapse.
   https://regex101.com/?flavor=javascript&regex=%5Cs%2B&testString=two%0A%20%20lines%0Aone&flags=gu */
export const reasonOf = (request: DecisionRequest): string => request.reason.replace(/\s+/gu, ' ').trim();
/* Control characters (Unicode category Cc), which the plane refuses in a reason: "a\u0007b" holds one; "a b" holds none.
   https://regex101.com/?flavor=javascript&regex=%5Cp%7BCc%7D&testString=a%07b%0Aa%20b&flags=u */
const CONTROL = /\p{Cc}/u;
const REASON_BYTES = new TextEncoder();

/* What is wrong with a decision before it is sent, or null. The plane checks the same rules (UTF-8 bytes, no control characters) and has the last word. */
export function decisionProblem(request: DecisionRequest, today: Date): string | null {
  const reason = reasonOf(request);
  if (!reason) return 'Give a reason for the decision.';
  if (CONTROL.test(reason)) return 'Remove the control characters from the reason.';
  if (REASON_BYTES.encode(reason).length > REASON_MAX) return `Keep the reason under ${REASON_MAX} bytes: shorter, or with fewer accented letters and symbols.`;
  if (request.disposition !== 'accepted_risk') return null;
  if (!DAY.test(request.expiresOn)) return 'Choose the last day the risk is accepted.';
  if (request.expiresOn <= dayAfter(today, 0)) return 'The last day must be after today.';
  if (request.expiresOn > dayAfter(today, ACCEPT_MAX_DAYS)) return 'Accept a risk for at most a year at a time.';
  return null;
}

/* The body a decision is sent with: the day only for an accepted risk, and the key that makes a retry the same decision. */
export function decisionBody(request: DecisionRequest, key: string): Record<string, string> {
  return {
    disposition: request.disposition, reason: reasonOf(request), idempotencyKey: key,
    ...(request.disposition === 'accepted_risk' ? { expiresOn: request.expiresOn } : {})
  };
}

/* ---- Exports ----------------------------------------------------------------------- */

const SARIF_LEVELS: Readonly<Record<Severity, string>> = Object.freeze({ critical: 'error', serious: 'error', warning: 'warning' });

/* A repository path as a SARIF URI reference: each segment percent-encoded, the slashes kept. */
export const uriOf = (path: string): string => path.split('/').map(encodeURIComponent).join('/');
const SARIF_BASE = 'REPOROOT';

/*
 * SARIF 2.1.0: one run per repository, engine and ruleset, each with the repository as its URI base and the
 * scanned commit as its revision; each result with its place, its trace as a code flow, and a decision as a
 * suppression.
 */
export function toSarif(findings: readonly Tracked[]): Record<string, unknown> {
  const runs = new Map<string, Tracked[]>();
  findings.forEach(one => {
    const key = `${one.assetId} ${one.commit} ${one.engineVersion} ${one.ruleset}`;
    runs.set(key, [...(runs.get(key) ?? []), one]);
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [...runs.values()].map(group => {
      const first = group[0] as Tracked;
      const rules = [...new Map(group.map(one => [one.ruleId, one])).values()].map(one => ({
        id: one.ruleId,
        shortDescription: { text: one.title },
        fullDescription: { text: one.why || one.title },
        help: { text: one.fix || one.why || one.title },
        properties: {
          category: one.category,
          tags: [one.evidence?.standards?.cwe, one.evidence?.standards?.owasp].filter((tag): tag is string => Boolean(tag))
        }
      }));
      return {
        tool: { driver: { name: 'Uranus', version: first.engineVersion, rules, properties: { ruleset: first.ruleset } } },
        originalUriBaseIds: { [SARIF_BASE]: { uri: `https://github.com/${first.fullName}/`, description: { text: first.fullName } } },
        versionControlProvenance: [{ repositoryUri: `https://github.com/${first.fullName}`, revisionId: first.commit }],
        results: group.map(one => ({
          ruleId: one.ruleId,
          level: SARIF_LEVELS[one.severity],
          message: { text: one.why ? `${one.title}. ${one.why}` : one.title },
          ...(one.path ? {
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: uriOf(one.path), uriBaseId: SARIF_BASE },
                ...(one.line ? { region: { startLine: one.line } } : {})
              }
            }]
          } : {}),
          ...(one.evidence && one.evidence.trace.length ? {
            codeFlows: [{
              threadFlows: [{
                locations: one.evidence.trace.map(step => ({
                  location: {
                    physicalLocation: { artifactLocation: { uri: uriOf(step.path), uriBaseId: SARIF_BASE }, region: { startLine: step.line } },
                    message: { text: `${roleLabel(step.role)}: ${step.note}` }
                  }
                }))
              }]
            }]
          } : {}),
          partialFingerprints: { 'nebulavisory/findingId': one.findingId },
          ...(statusOf(one) !== 'open' && one.disposition ? {
            suppressions: [{ kind: 'external', status: 'accepted', justification: `${statusLabel(statusOf(one))}: ${one.disposition.reason}` }]
          } : {}),
          properties: {
            severity: one.severity, verdict: one.verdict, asset: one.fullName, commit: one.commit, trend: one.trend,
            firstSeen: one.firstSeen, occurrences: one.occurrences, evidence: one.evidence?.kind ?? null
          }
        }))
      };
    })
  };
}

/* A spreadsheet cell: quoted, and a leading formula character neutralised so a spreadsheet does not run it. */
function cell(value: unknown): string {
  const text = value === null || value === undefined ? '' : String(value);
  /* A cell a spreadsheet would run: matches "=SUM(A1)" and "@cmd", refuses "SUM".
     https://regex101.com/?flavor=javascript&regex=%5E%5B%3D%2B%5C-%40%5Ct%5Cr%5D&testString=%3DSUM%28A1%29%0A%40cmd%0ASUM */
  const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  /* Every double quote, doubled inside the quoted cell: 'say "hi"' becomes 'say ""hi""'; 'say hi' holds none.
     https://regex101.com/?flavor=javascript&regex=%22&testString=say%20%22hi%22%0Asay%20hi&flags=g */
  return `"${safe.replace(/"/g, '""')}"`;
}

export const CSV_COLUMNS = Object.freeze([
  'severity', 'status', 'title', 'rule', 'category', 'cwe', 'owasp', 'asset', 'location', 'commit', 'trend', 'first_seen',
  'occurrences', 'verdict', 'evidence', 'engine', 'finding_id', 'decision_reason', 'accepted_until'
]);

export function toCsv(findings: readonly Tracked[]): string {
  const rows = findings.map(one => [
    severityLabel(one.severity), statusLabel(statusOf(one)), one.title, one.ruleId, categoryLabel(one.category), one.evidence?.standards?.cwe ?? '',
    one.evidence?.standards?.owasp ?? '', one.fullName, locationOf(one) ?? '', one.commit, trendLabel(one.trend), one.firstSeen, one.occurrences,
    one.verdict, one.evidence?.kind ?? '', `Uranus ${one.engineVersion}`, one.findingId, one.disposition?.reason ?? '',
    one.disposition?.state === 'accepted_risk' ? one.disposition.expiresAt ?? '' : ''
  ].map(cell).join(','));
  return `${[CSV_COLUMNS.map(cell).join(','), ...rows].join('\r\n')}\r\n`;
}

/*
 * The evidence as JSON: the standing as read, with what it is and when it was taken. Given the findings shown
 * under filters, it holds those alone, summarised alone, and leaves out what the latest scans did not see.
 */
export function toEvidenceJson(standing: Standing, generatedAt: Date, shown: readonly Tracked[] | null = null): Record<string, unknown> {
  const held = shown ? { ...standing, tracked: shown, resolved: [] } : standing;
  return {
    schema: 'nebulavisory.findings/1',
    generatedAt: generatedAt.toISOString(),
    scope: shown ? 'findings shown under the page\'s filters' : 'every finding the service returned',
    assetsScanned: standing.assetsScanned,
    truncated: { findings: standing.trackedTruncated, notSeenInLatestScan: standing.resolvedTruncated },
    summary: summarise(held),
    findings: held.tracked,
    ...(shown ? {} : { notSeenInLatestScan: standing.resolved })
  };
}
