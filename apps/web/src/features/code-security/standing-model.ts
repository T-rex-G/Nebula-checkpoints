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
 * The findings-only exports are built from the same reading: CSV for
 * spreadsheets and JSON for evidence, each of findings alone, and saying so.
 * What was assessed -- every repository in scope, its scans, coverage and
 * failures, and SARIF with one run per scan -- is assessment-export.ts's.
 * Neither carries source text, because the answer holds none.
 */
import { top25Of } from '../../../../../packages/contracts/src/cwe-top25.ts';
import type { Look } from '../assets/assets-model.ts';
import { readKnownCount } from './known-model.ts';
import type { KnownCount } from './known-model.ts';
import type { Finding, ScanStage, ScanState, Severity } from './scan-model.ts';
import { SCAN_STAGES, SCAN_STATES, SEVERITIES, categoryLabel, locationOf, setsAside, severityLabel, shortCommit } from './scan-model.ts';

export const FINDINGS_PATH = '/api/code-security/v1/findings';
export const findingsPath = (assetId?: string): string => (assetId ? `${FINDINGS_PATH}?assetId=${encodeURIComponent(assetId)}` : FINDINGS_PATH);
export const decisionsPath = (assetId: string, findingId: string): string =>
  `/api/code-security/v1/assets/${encodeURIComponent(assetId)}/findings/${encodeURIComponent(findingId)}/decisions`;

/* ---- Evidence, version 1 ------------------------------------------------------- */

export const EVIDENCE_KINDS = Object.freeze(['fact', 'pattern', 'traced', 'surface'] as const);
export type EvidenceKind = (typeof EVIDENCE_KINDS)[number];
export const STEP_ROLES = Object.freeze(['entrypoint', 'propagation', 'sink'] as const);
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
  readonly secret: SecretMark | null;
  readonly waived: WaivedBy | null;
}
/* Where the scanned repository itself waives a finding: in a note beside the code, or in its own policy file. */
export const WAIVED_BY = Object.freeze(['source', 'policy'] as const);
export type WaivedBy = (typeof WAIVED_BY)[number];
/* Where a committed credential stands in its file, by the detector that knew it (ADR-120): never the value. `count` is every place, `lines` the first of them. */
export interface SecretMark {
  readonly rule: string; readonly count: number; readonly lines: readonly number[]; readonly truncated: boolean; readonly encoding: string | null;
}

/* ---- A dependency finding's advisories, as bound at publication (ADR-114 §5) ------- */

/*
 * How far the plane bound the advisories the engine named to the scan's own lookups of the attempt that published:
 * nothing named (not_applicable), no lookup of the package version (unasked), only an earlier attempt's (stale), this
 * attempt's unanswered (unavailable), answered without confirming every id and CVE (checked), or all confirmed (verified).
 */
export const ADVISORY_BINDINGS = Object.freeze(['not_applicable', 'unasked', 'stale', 'unavailable', 'checked', 'verified'] as const);
export type AdvisoryBinding = (typeof ADVISORY_BINDINGS)[number];
/*
 * An advisory the scan's own lookups named, with the CVE its record named when that was confirmed too, and the lookups
 * that named them: the dependencies read gives each one's time and its answer's SHA-256. Null for one kept before 051.
 */
export interface BoundAdvisory {
  readonly id: string; readonly cve: string | null;
  readonly queryLookupId: string | null; readonly recordLookupId: string | null;
}

/* ---- The standing --------------------------------------------------------------- */

export const DISPOSITIONS = Object.freeze(['open', 'accepted_risk', 'false_positive'] as const);
export type DispositionState = (typeof DISPOSITIONS)[number];
/*
 * Since when, by the scan before: new (that scan read everything under the same rules and did not find it), first
 * reported (it read less, or under other rules, so since when is not known), returned (an earlier scan found it, that
 * one did not), persisting, or no scan before to compare with.
 */
export const TRENDS = Object.freeze(['new', 'first_reported', 'returned', 'persisting', 'first_scan'] as const);
export type Trend = (typeof TRENDS)[number];
/*
 * A finding an earlier scan held and the latest does not: no longer found (a scan since read everything under the same
 * rules without it), reported by other rules than the latest scan's, or not seen by a latest scan that read less.
 */
export const RESOLVED_STATES = Object.freeze(['no_longer_found', 'rules_changed', 'not_seen'] as const);
export type ResolvedState = (typeof RESOLVED_STATES)[number];

export interface Disposition {
  readonly state: DispositionState; readonly reason: string; readonly expiresAt: string | null; readonly decidedAt: string; readonly lapsed: boolean;
}

export interface Tracked extends Finding {
  readonly evidence: Evidence | null;
  /* Null for a finding published before bindings were kept (047), which says nothing about its advisories. */
  readonly advisoryBinding: AdvisoryBinding | null;
  /* The advisories the store kept for it: only what the scan's own lookups named. */
  readonly advisories: readonly BoundAdvisory[];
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
  readonly assetId: string; readonly fullName: string; readonly firstSeen: string; readonly lastSeen: string; readonly state: ResolvedState;
  /* For one no longer found: when the first scan that read everything under the same rules without it finished. Else null. */
  readonly notFoundAt: string | null;
}

/* One scan of an asset, as the assessment names it (findings.rs ScanRecord). */
export interface ScanRecord {
  readonly scanId: string; readonly state: ScanState; readonly reason: string; readonly commit: string; readonly engine: string;
  readonly engineVersion: string; readonly ruleset: string; readonly rulesetDigest: string | null; readonly attempts: number;
  readonly maxAttempts: number; readonly requestedAt: string; readonly startedAt: string | null; readonly finishedAt: string | null;
  readonly findingCount: number | null; readonly failedStage: ScanStage | null;
  /* For a running scan whose last attempt stopped answering with attempts left: when it may be tried again. Else null. */
  readonly retryAt: string | null;
  /* For a running scan whose latest attempt stopped answering: when its lease ran out. Null while an attempt holds it. */
  readonly lapsedAt: string | null;
}
/* Whose days a result's clock holds: the repository's audit policy file, or the defaults for a file that could not be read or none at all. */
export const CLOCK_SOURCES = Object.freeze(['repository', 'invalid', 'default'] as const);
export type ClockSource = (typeof CLOCK_SOURCES)[number];
/* Days to act on an open finding, by severity, each a whole number from 1 to 365, and whose they are. */
export interface Sla extends Readonly<Record<Severity, number>> { readonly source: ClockSource }
/*
 * What a succeeded scan read, in its coverage's own numbers. unsupported is null for a scan counted before classes were;
 * sla is null when the scan was published before days were kept, or did not read the repository's audit policy file.
 * waived is whether its findings are with those that the repository waives: a scan of before left those out.
 */
export interface CoverageSummary {
  readonly complete: boolean; readonly limits: readonly string[]; readonly eligible: number; readonly read: number;
  readonly unsupported: number | null; readonly oversize: number; readonly unreadable: number; readonly sla: Sla | null; readonly waived: boolean;
}
export interface SucceededScan extends ScanRecord { readonly coverage: CoverageSummary }
/* The commit the default branch was at when GitHub was last asked, by its owner: an answer at a time, not the branch now. */
export interface Head { readonly branch: string; readonly sha: string; readonly checkedAt: string }
/* An asset in scope: selected now or scanned before, with its latest scan whatever its end, and its latest that succeeded. */
export interface AssetAssessment {
  readonly assetId: string; readonly fullName: string; readonly defaultBranch: string; readonly presence: string; readonly selected: boolean;
  /* An authority covers it now. A selected asset without one (its installation suspended, its proof lapsed) is scanned no more. */
  readonly authorityCurrent: boolean;
  /* Null when nobody asked yet. */
  readonly head: Head | null;
  readonly latestScan: ScanRecord | null; readonly latestSucceeded: SucceededScan | null;
  /* What the deployment's feed of advisories says of its packages; null where none judged it. */
  readonly known: KnownCount | null;
}

export interface Standing {
  readonly tracked: readonly Tracked[];
  readonly resolved: readonly Resolved[];
  readonly assetsScanned: number;
  /* The service returns at most its first 5,000 findings (most severe first) and 1,000 resolved: these say it stopped there. */
  readonly trackedTruncated: boolean;
  readonly resolvedTruncated: boolean;
  /* Every asset in scope, at most the service's first 1,000 by name; assetsTruncated says it stopped there. */
  readonly assets: readonly AssetAssessment[];
  readonly assetsTruncated: boolean;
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

function readSecret(one: unknown): SecretMark | null {
  if (!isRecord(one) || !isText(one.rule) || !isCount(one.count) || !Array.isArray(one.lines) || !one.lines.every(isCount)) return null;
  return { rule: one.rule, count: one.count, lines: one.lines, truncated: one.truncated === true, encoding: textOrNull(one.encoding) };
}
/* A credential's places in words: every one of them, or how many there are and the first. */
export function secretPlaces(secret: SecretMark): string {
  if (!secret.lines.length) return 'The file itself, known by its name and not opened';
  const places = `${secret.count.toLocaleString('en')} ${secret.count === 1 ? 'place' : 'places'}`;
  return `${places}, ${secret.truncated ? 'the first ' : ''}on ${secret.lines.length === 1 ? 'line' : 'lines'} ${secret.lines.join(', ')}`;
}
/* What is still true of a credential that a scan no longer finds. */
export const SECRET_GONE = 'Gone from the scanned commit only: earlier commits may still hold it, so it is safe once it is revoked.';
const SECRET_RULE = 'SCR-001';
export const isSecret = (one: Pick<Resolved, 'ruleId'>): boolean => one.ruleId === SECRET_RULE;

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
    blocker: textOrNull(one.blocker), check: textOrNull(one.check), standards, subject, secret: readSecret(one.secret),
    waived: oneOf(WAIVED_BY, one.waived) ? one.waived : null
  };
}

function readDisposition(one: unknown): Disposition | null | undefined {
  if (one === null || one === undefined) return null;
  if (!isRecord(one) || !oneOf(DISPOSITIONS, one.state) || typeof one.reason !== 'string' || !isText(one.decidedAt) || typeof one.lapsed !== 'boolean') return undefined;
  return { state: one.state, reason: one.reason, expiresAt: textOrNull(one.expiresAt), decidedAt: one.decidedAt, lapsed: one.lapsed };
}

/* A finding's kept advisories: none when the plane names none, or undefined when they are not what it writes, which refuses the answer. */
function readAdvisories(one: unknown): BoundAdvisory[] | undefined {
  if (one === undefined || one === null) return [];
  if (!Array.isArray(one)) return undefined;
  const read = one.map(each => (isRecord(each) && isText(each.id) && (each.cve === null || isText(each.cve))
    ? { id: each.id, cve: each.cve, queryLookupId: textOrNull(each.queryLookupId), recordLookupId: textOrNull(each.recordLookupId) } : null));
  return read.every((each): each is BoundAdvisory => each !== null) ? read : undefined;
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
  const advisoryBinding = one.advisoryBinding ?? null;
  const advisories = readAdvisories(one.advisories);
  if (!(advisoryBinding === null || oneOf(ADVISORY_BINDINGS, advisoryBinding)) || advisories === undefined) return null;
  return {
    findingId, ruleId, category, severity, verdict, title, why, fix, path: path ?? null, line: line ?? null,
    evidence: readEvidence(one.evidence), advisoryBinding, advisories, assetId, fullName, scanId, commit, engineVersion, ruleset, firstSeen, occurrences, trend, disposition
  };
}

function readResolved(one: unknown): Resolved | null {
  if (!isRecord(one)) return null;
  const { findingId, ruleId, severity, title, path, assetId, fullName, firstSeen, lastSeen, state, notFoundAt } = one;
  if (!isText(findingId) || !isText(ruleId) || !oneOf(SEVERITIES, severity) || !isText(title) || !(path === null || isText(path))) return null;
  if (!isText(assetId) || !isText(fullName) || !isText(firstSeen) || !isText(lastSeen) || !oneOf(RESOLVED_STATES, state) || !textOrNullOk(notFoundAt)) return null;
  /* Only a finding a whole scan did not find has a time it was not found at, and always one. */
  if ((state === 'no_longer_found') !== (notFoundAt !== null)) return null;
  return { findingId, ruleId, severity, title, path, assetId, fullName, firstSeen, lastSeen, state, notFoundAt };
}

const textOrNullOk = (value: unknown): value is string | null => value === null || isText(value);
const countOrNull = (value: unknown): value is number | null => value === null || isCount(value);
/* The plane's UTC instant: "2026-12-20T09:45:30Z" matches; "2026-12-20 09:45" does not.
   https://regex101.com/?flavor=javascript&regex=%5E%5Cd%7B4%7D-%5Cd%7B2%7D-%5Cd%7B2%7DT%5Cd%7B2%7D%3A%5Cd%7B2%7D%3A%5Cd%7B2%7DZ%24&testString=2026-12-20T09%3A45%3A30Z%0A2026-12-20%2009%3A45 */
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
export const isInstant = (value: unknown): value is string => typeof value === 'string' && INSTANT.test(value) && !Number.isNaN(Date.parse(value));
export const instantOrNull = (value: unknown): value is string | null => value === null || isInstant(value);
const SLA_MAX_DAYS = 365;
const isSlaDays = (value: unknown): value is number => isCount(value) && value >= 1 && value <= SLA_MAX_DAYS;

function readScanRecord(one: unknown): ScanRecord | null {
  if (!isRecord(one) || !isText(one.scanId) || !oneOf(SCAN_STATES, one.state) || !isText(one.reason) || !isText(one.commit)) return null;
  const { engine, engineVersion, ruleset, rulesetDigest, attempts, maxAttempts, requestedAt, startedAt, finishedAt, findingCount, failedStage, retryAt, lapsedAt } = one;
  if (!isText(engine) || !isText(engineVersion) || !isText(ruleset) || !textOrNullOk(rulesetDigest) || !isCount(attempts) || !isCount(maxAttempts)) return null;
  if (!isText(requestedAt) || !textOrNullOk(startedAt) || !textOrNullOk(finishedAt) || !countOrNull(findingCount)) return null;
  if (!(failedStage === null || oneOf(SCAN_STAGES, failedStage)) || !instantOrNull(retryAt) || !instantOrNull(lapsedAt)) return null;
  return {
    scanId: one.scanId, state: one.state, reason: one.reason, commit: one.commit, engine, engineVersion, ruleset, rulesetDigest, attempts, maxAttempts,
    requestedAt, startedAt, finishedAt, findingCount, failedStage, retryAt, lapsedAt
  };
}

/* A result's days and whose, null when it names none, or undefined when they are not what the plane writes, which refuses the answer. */
function readSla(one: unknown): Sla | null | undefined {
  if (one === null) return null;
  if (!isRecord(one) || !oneOf(CLOCK_SOURCES, one.source)) return undefined;
  const { critical, serious, warning, source } = one;
  return isSlaDays(critical) && isSlaDays(serious) && isSlaDays(warning) ? { critical, serious, warning, source } : undefined;
}

function readCoverageSummary(one: unknown): CoverageSummary | null {
  if (!isRecord(one) || typeof one.complete !== 'boolean' || !Array.isArray(one.limits) || !one.limits.every(isText)) return null;
  const { eligible, read, unsupported, oversize, unreadable } = one;
  if (!isCount(eligible) || !isCount(read) || !countOrNull(unsupported) || !isCount(oversize) || !isCount(unreadable)) return null;
  const sla = readSla(one.sla);
  if (sla === undefined) return null;
  return { complete: one.complete, limits: [...one.limits], eligible, read, unsupported, oversize, unreadable, sla, waived: one.waived === true };
}

/* The branch's commit as last asked, null when it was not, or undefined when it is not what the plane writes, which refuses the answer. */
export function readHead(one: unknown): Head | null | undefined {
  if (one === null) return null;
  if (!isRecord(one) || !isText(one.branch) || !isText(one.sha) || typeof one.checkedAt !== 'string' || !INSTANT.test(one.checkedAt)) return undefined;
  return { branch: one.branch, sha: one.sha, checkedAt: one.checkedAt };
}

export function readAssessment(one: unknown): AssetAssessment | null {
  if (!isRecord(one) || !isText(one.assetId) || !isText(one.fullName) || typeof one.defaultBranch !== 'string' || !isText(one.presence)) return null;
  if (typeof one.selected !== 'boolean' || typeof one.authorityCurrent !== 'boolean') return null;
  const latestScan = one.latestScan === null ? null : readScanRecord(one.latestScan);
  if (one.latestScan !== null && latestScan === null) return null;
  const succeeded = one.latestSucceeded === null ? null : readScanRecord(one.latestSucceeded);
  const coverage = isRecord(one.latestSucceeded) ? readCoverageSummary(one.latestSucceeded.coverage) : null;
  if (one.latestSucceeded !== null && (succeeded === null || coverage === null)) return null;
  const head = readHead(one.head);
  const known = readKnownCount(one.known);
  if (head === undefined || known === undefined) return null;
  return {
    assetId: one.assetId, fullName: one.fullName, defaultBranch: one.defaultBranch, presence: one.presence, selected: one.selected,
    authorityCurrent: one.authorityCurrent, head, known,
    latestScan, latestSucceeded: succeeded && coverage ? { ...succeeded, coverage } : null
  };
}

/* The standing, or null when any part of the answer is not what the service writes: a partial answer is never shown as a whole one. */
export function readStanding(body: unknown): Standing | null {
  if (!isRecord(body) || !Array.isArray(body.tracked) || !Array.isArray(body.resolved) || !isCount(body.assetsScanned)) return null;
  const tracked = body.tracked.map(readTracked);
  const resolved = body.resolved.map(readResolved);
  if (!tracked.every((one): one is Tracked => one !== null) || !resolved.every((one): one is Resolved => one !== null)) return null;
  if (typeof body.trackedTruncated !== 'boolean' || typeof body.resolvedTruncated !== 'boolean') return null;
  if (!Array.isArray(body.assets) || typeof body.assetsTruncated !== 'boolean') return null;
  const assets = body.assets.map(readAssessment);
  if (!assets.every((one): one is AssetAssessment => one !== null)) return null;
  return {
    tracked, resolved, assetsScanned: body.assetsScanned, trackedTruncated: body.trackedTruncated, resolvedTruncated: body.resolvedTruncated,
    assets, assetsTruncated: body.assetsTruncated
  };
}

/* ---- Each asset's standing ----------------------------------------------------------- */

/*
 * Where an asset stands, from its latest scan: not scanned; a scan queued or running; one that failed, was cancelled or was
 * stopped (fenced); or a result, which is partial when its coverage was not complete, whatever it found, and otherwise
 * zero findings or findings. Incomplete coverage is never read as clean.
 */
export const ASSET_STATUSES = Object.freeze(['not_scanned', 'queued', 'in_progress', 'failed', 'cancelled', 'fenced', 'partial', 'zero_findings', 'findings'] as const);
export type AssetStatus = (typeof ASSET_STATUSES)[number];
/*
 * Why what is shown for an asset may not be current: it is no longer selected or listed, no authority covers it now though
 * it is selected (its installation is suspended or could not be proven again, so no scan may read it), a newer scan did not
 * succeed or is still going (what is shown is from an older one), the default branch was at another commit when it was
 * last asked about, its result is older than STALE_AFTER_DAYS, or that is from before scans listed what the repository
 * itself waives, and left it out without a word. The service counts by the same reasons (posture/coverage.rs, is_current).
 */
export const STALE_REASONS = Object.freeze(['not_selected', 'removed', 'authority_lapsed', 'newer_scan_unsuccessful', 'scan_queued', 'scan_in_progress', 'head_moved', 'aged', 'waived_not_listed'] as const);
export type StaleReason = (typeof STALE_REASONS)[number];
export const STALE_AFTER_DAYS = 30;
const DAY_MS = 86_400_000;

export interface AssetStanding {
  readonly asset: AssetAssessment;
  readonly status: AssetStatus;
  /* Counted in the workspace's current numbers: selected now and still listed by its installation. */
  readonly counted: boolean;
  readonly stale: boolean;
  readonly staleReasons: readonly StaleReason[];
}

const LISTED = 'listed';
export const isCounted = (asset: AssetAssessment): boolean => asset.selected && asset.presence === LISTED;
/* Complete as the coverage says and as its own numbers agree, as isComplete reads a scan's full coverage. */
export const coverageComplete = (coverage: CoverageSummary): boolean =>
  coverage.complete && coverage.read >= coverage.eligible && coverage.unreadable === 0;
const UNSUCCESSFUL: ReadonlySet<ScanState> = new Set(['failed', 'cancelled', 'fenced']);

/*
 * What the last check of the default branch says of the result shown: moved (the branch was at another commit), current
 * (at the commit scanned), or unknown, when nobody asked since that result's scan was requested, or asked about a
 * branch that is no longer the default.
 */
export type HeadState = 'moved' | 'current' | 'unknown';
export function headState(asset: AssetAssessment): HeadState {
  const { head, latestSucceeded: result } = asset;
  if (!head || !result || head.branch !== asset.defaultBranch) return 'unknown';
  if (head.sha === result.commit) return 'current';
  return Date.parse(head.checkedAt) > Date.parse(result.requestedAt) ? 'moved' : 'unknown';
}

/* Asks GitHub for the default branch's commit now, through the service; a minute-old answer is given again. */
export const headPath = (assetId: string): string => `/api/code-security/v1/assets/${encodeURIComponent(assetId)}/head`;
export const readChecked = (body: unknown): Head | null => (isRecord(body) ? readHead(body.head) ?? null : null);
/* What the last check of the branch says, in a sentence, with its time: never that the branch has not moved since. */
export function headText(asset: AssetAssessment, when: (at: string) => string): string {
  const { head, latestSucceeded: result, defaultBranch } = asset;
  if (!head || head.branch !== defaultBranch) return `Whether ${defaultBranch} has newer commits than the result shown is not known: it has not been checked.`;
  const at = `${head.branch} was at ${shortCommit(head.sha)} when checked ${when(head.checkedAt)}`;
  const state = headState(asset);
  if (state === 'current') return `${at}: the commit of the result shown.`;
  if (state === 'moved') return `${at}. The result shown is of ${shortCommit(result?.commit ?? '')}, so what changed since is not in it: start a scan to read it.`;
  return result ? `${at}, before the scan of the result shown was asked for. Check again to compare them.` : `${at}. There is no result to compare it with yet.`;
}

function statusOfAsset(asset: AssetAssessment): AssetStatus {
  const latest = asset.latestScan;
  if (!latest) return 'not_scanned';
  if (latest.state === 'queued') return 'queued';
  if (latest.state === 'running') return 'in_progress';
  if (latest.state !== 'succeeded') return latest.state as AssetStatus;
  const result = asset.latestSucceeded;
  if (!result || !coverageComplete(result.coverage)) return 'partial';
  return (result.findingCount ?? 0) > 0 ? 'findings' : 'zero_findings';
}

export function assetStanding(asset: AssetAssessment, now: Date): AssetStanding {
  const latest = asset.latestScan;
  const result = asset.latestSucceeded;
  const finished = result?.finishedAt ? Date.parse(result.finishedAt) : Number.NaN;
  const reasons: [boolean, StaleReason][] = [
    [!asset.selected, 'not_selected'],
    [asset.presence !== LISTED, 'removed'],
    [isCounted(asset) && !asset.authorityCurrent, 'authority_lapsed'],
    [Boolean(result && latest && UNSUCCESSFUL.has(latest.state)), 'newer_scan_unsuccessful'],
    [Boolean(result && latest?.state === 'queued'), 'scan_queued'],
    [Boolean(result && latest?.state === 'running'), 'scan_in_progress'],
    [headState(asset) === 'moved', 'head_moved'],
    [Number.isFinite(finished) && now.getTime() - finished > STALE_AFTER_DAYS * DAY_MS, 'aged'],
    [Boolean(result && !result.coverage.waived), 'waived_not_listed']
  ];
  const staleReasons = reasons.filter(([applies]) => applies).map(([, reason]) => reason);
  return { asset, status: statusOfAsset(asset), counted: isCounted(asset), stale: staleReasons.length > 0, staleReasons };
}

const STATUS_WORDS: Readonly<Record<AssetStatus, string>> = Object.freeze({
  not_scanned: 'Not scanned', queued: 'Scan queued', in_progress: 'Scan in progress', failed: 'Last scan failed', cancelled: 'Last scan cancelled',
  fenced: 'Last scan stopped', partial: 'Partial', zero_findings: 'No findings, read in full', findings: 'Findings'
});
export const assetStatusLabel = (status: AssetStatus): string => STATUS_WORDS[status];
/*
 * An asset's state as a coverage list says it: what the latest scan came to, with a result read in full said as such
 * whatever it found (the counts say what), and a look that is never good for less than a full read.
 */
const COVERAGE_WORDS: Readonly<Record<AssetStatus, string>> = Object.freeze({
  not_scanned: 'Not scanned', queued: 'Queued', in_progress: 'Scanning', failed: 'Last scan failed', cancelled: 'Last scan cancelled',
  fenced: 'Last scan stopped', partial: 'Partial', zero_findings: 'Read in full', findings: 'Read in full'
});
export const assetCoverageWord = (status: AssetStatus): string => COVERAGE_WORDS[status];
const ASSET_LOOKS: Readonly<Record<AssetStatus, Look>> = Object.freeze({
  not_scanned: { tone: 'pending', glyph: 'ring' }, queued: { tone: 'info', glyph: 'ring' }, in_progress: { tone: 'info', glyph: 'dot' }, failed: { tone: 'critical', glyph: 'cross' },
  cancelled: { tone: 'neutral', glyph: 'dash' }, fenced: { tone: 'serious', glyph: 'stop' }, partial: { tone: 'serious', glyph: 'alert' },
  zero_findings: { tone: 'good', glyph: 'check' }, findings: { tone: 'good', glyph: 'check' }
});
export const assetStatusLook = (status: AssetStatus): Look => ASSET_LOOKS[status];
const STALE_WORDS: Readonly<Record<StaleReason, string>> = Object.freeze({
  not_selected: 'no longer selected', removed: 'no longer listed by its installation',
  authority_lapsed: 'its GitHub connection is suspended or not proven now, so no scan can read it', newer_scan_unsuccessful: 'a newer scan did not finish with a result',
  scan_queued: 'a newer scan is queued', scan_in_progress: 'a newer scan is in progress',
  head_moved: 'its default branch was at a newer commit when last checked', aged: `its result is more than ${STALE_AFTER_DAYS} days old`,
  waived_not_listed: 'its result was made before findings waived in the code were listed'
});
export const staleLabel = (reason: StaleReason): string => STALE_WORDS[reason];
/* A counted result is 'from an earlier scan' only when a later scan has not given one; otherwise it is the latest, just not current. */
const LATER_SCAN_REASONS: ReadonlySet<StaleReason> = new Set(['newer_scan_unsuccessful', 'scan_queued', 'scan_in_progress']);
export const staleLine = (reasons: readonly StaleReason[], earlierPrefix: string): string =>
  `${reasons.some(reason => LATER_SCAN_REASONS.has(reason)) ? earlierPrefix : 'Not current'}: ${reasons.map(staleLabel).join('; ')}`;

/* The same in a few words, for a row of a table: what is newer is told as it was last known. */
const STALE_SHORT: Readonly<Record<StaleReason, string>> = Object.freeze({
  not_selected: 'no longer selected', removed: 'no longer listed', authority_lapsed: 'GitHub access not proven now', newer_scan_unsuccessful: 'newer scan without a result',
  scan_queued: 'newer scan queued', scan_in_progress: 'newer scan in progress', head_moved: 'newer commit when last checked', aged: `result over ${STALE_AFTER_DAYS} days old`,
  waived_not_listed: 'waived findings not listed'
});
export const staleShort = (reasons: readonly StaleReason[]): string => `Not current: ${reasons.map(one => STALE_SHORT[one]).join(', ')}`;

/* The workspace's assets counted now, by status, and the rest reported but not counted. */
export interface Assessment {
  readonly counted: number;
  /* Counted assets whose latest succeeded scan there is, and those of them read in full. */
  readonly withResult: number;
  readonly complete: number;
  readonly byStatus: Readonly<Record<AssetStatus, number>>;
  /* The counted assets with no result read in full (counted - complete), by status: a last scan that failed after one read in full is not here. */
  readonly shortByStatus: Readonly<Record<AssetStatus, number>>;
  /* The counted assets whose result found credentials it did not list, and those whose result left out what the repository waives. */
  readonly setAside: number;
  readonly waivedOut: number;
  /* Selected before, or scanned, and no longer selected or listed: shown with their status, not counted. */
  readonly notCounted: number;
  readonly truncated: boolean;
}

export function assess(standing: Standing, now: Date): Assessment {
  const all = standing.assets.map(asset => assetStanding(asset, now));
  const counted = all.filter(one => one.counted);
  const tally = (rows: readonly AssetStanding[]): Record<AssetStatus, number> =>
    Object.fromEntries(ASSET_STATUSES.map(status => [status, rows.filter(one => one.status === status).length])) as Record<AssetStatus, number>;
  const withResult = counted.filter(one => one.asset.latestSucceeded);
  const short = counted.filter(one => !one.asset.latestSucceeded || !coverageComplete(one.asset.latestSucceeded.coverage));
  return {
    counted: counted.length, withResult: withResult.length, complete: counted.length - short.length,
    byStatus: tally(counted), shortByStatus: tally(short), setAside: counted.filter(one => setsAside(one.asset.latestSucceeded?.coverage.limits ?? [])).length,
    waivedOut: counted.filter(one => one.staleReasons.includes('waived_not_listed')).length, notCounted: all.length - counted.length, truncated: standing.assetsTruncated
  };
}

/*
 * The standing as it counts now: the findings of assets no longer selected or listed left out of the numbers (their
 * history is kept by the service, and the assessment still names them), and the scanned count with them.
 */
export function currentStanding(standing: Standing): Standing {
  const excluded = standing.assets.filter(asset => !isCounted(asset));
  if (!excluded.length) return standing;
  const out = new Set(excluded.map(asset => asset.assetId));
  const kept = <T extends { readonly assetId: string }>(rows: readonly T[]): T[] => rows.filter(one => !out.has(one.assetId));
  return {
    ...standing, tracked: kept(standing.tracked), resolved: kept(standing.resolved),
    assetsScanned: Math.max(0, standing.assetsScanned - excluded.filter(asset => asset.latestSucceeded).length)
  };
}
/* The answer read and counted as it stands now: how every page that counts findings reads it. */
export const readCurrentStanding = (body: unknown): Standing | null => {
  const read = readStanding(body);
  return read ? currentStanding(read) : null;
};

/*
 * The assets whose latest result holds more findings than the answer lists, when the answer was cut short: each can be
 * asked for alone. The scan's own count says so, so an asset that is all there is not asked for again.
 */
export function shortAssets(standing: Standing): readonly string[] {
  if (!standing.trackedTruncated) return [];
  const held = new Map<string, number>();
  standing.tracked.forEach(one => held.set(one.assetId, (held.get(one.assetId) ?? 0) + 1));
  return standing.assets.filter(isCounted).map(one => ({ id: one.assetId, count: one.latestSucceeded?.findingCount ?? 0 }))
    .filter(one => one.count > (held.get(one.id) ?? 0)).map(one => one.id);
}
/*
 * The standing with these assets' own answers in place of what it held of them. It is whole only when every asset cut
 * short was asked for and none of those answers was cut itself.
 */
export function withAnswers(standing: Standing, answers: ReadonlyMap<string, Standing>): Standing {
  const own = <T extends { readonly assetId: string }>(rows: readonly T[], of: (part: Standing) => readonly T[]): readonly T[] =>
    [...rows.filter(one => !answers.has(one.assetId)), ...[...answers.values()].flatMap(of)];
  const missing = shortAssets(standing).some(id => !answers.has(id));
  const parts = [...answers.values()];
  return {
    ...standing, tracked: own(standing.tracked, part => part.tracked), resolved: own(standing.resolved, part => part.resolved),
    assets: standing.assets.map(one => answers.get(one.assetId)?.assets.find(asset => asset.assetId === one.assetId) ?? one),
    trackedTruncated: standing.trackedTruncated && (missing || parts.some(part => part.trackedTruncated))
  };
}

const repositories = (count: number): string =>`${count} ${count === 1 ? 'repository' : 'repositories'}`;

const WAIVED_OUT = 'findings waived in the code were left out: a new scan lists them.';
/*
 * What to say when nothing is open: "nothing is open" only when every counted repository's latest result read it in
 * full (and the list was not cut short); otherwise that nothing open was found in what was read, which is not clean.
 * Either way, with the credentials that were found and are in no list, and what an older result left out: that is open
 * here until somebody decides about it, so where there may be some, nothing is said to be listed and not to be open.
 */
export function nothingOpenText(assessment: Assessment): string {
  const { counted, withResult, complete, setAside, waivedOut, truncated } = assessment;
  if (withResult === 0) return 'No repository has a finished scan, so nothing can be called open or clean.';
  const aside = `${setAside > 0 ? ` In ${setAside} of them, values that look like credentials were found and set aside.` : ''}${waivedOut > 0 ? ` In ${waivedOut} of them, ${WAIVED_OUT}` : ''}`;
  if (!truncated && counted > 0 && complete === counted) return `${waivedOut > 0 ? 'No open finding is listed' : 'Nothing is open'} in ${repositories(counted)} scanned, each read in full.${aside}`;
  const short = counted - complete;
  return `${waivedOut > 0 ? 'No open finding is listed' : 'No open findings'} in what was read, but ${short} of ${repositories(counted)} ${short === 1 ? 'has' : 'have'} no scan that read it in full, so this is not a clean result.${aside}`;
}

/* What is missing from the numbers, or null when every counted repository was read in full and all that was found there is listed. */
export function coverageCaveat(assessment: Assessment): string | null {
  const { shortByStatus, counted, complete, waivedOut } = assessment;
  const older = waivedOut > 0 ? `In ${waivedOut} of ${repositories(counted)}, ${WAIVED_OUT}` : '';
  if (counted === complete && !assessment.truncated) return older || null;
  /* Only the statuses of the repositories short of a full read, so the parts add up to the count they explain. */
  const parts = ASSET_STATUSES.filter(status => shortByStatus[status] > 0)
    .map(status => `${shortByStatus[status]} ${assetStatusLabel(status).toLowerCase()}`);
  const which = parts.length ? ` (${parts.join(', ')})` : '';
  const cut = assessment.truncated ? ' Only the first 1,000 repositories were assessed.' : '';
  return `${counted - complete} of ${repositories(counted)} not read in full${which}: findings there may be missing.${cut}${older ? ` ${older}` : ''}`;
}

/* When no counted repository has a result: what happened instead, so a failed scan never reads as nothing to see. */
export function noResultText(assessment: Assessment): string {
  const { byStatus } = assessment;
  const tried = (['queued', 'in_progress', 'failed', 'cancelled', 'fenced'] as const).filter(status => byStatus[status] > 0)
    .map(status => `${byStatus[status]} ${assetStatusLabel(status).toLowerCase()}`);
  if (!tried.length) return 'No repository has been scanned yet, so there is no posture to show. That is not a clean result.';
  return `No scan has finished with a result yet: ${tried.join(', ')}. That is not a clean result.`;
}

/* What each way of being gone does and does not say. */
const RESOLVED_SENTENCES: Readonly<Record<ResolvedState, string>> = Object.freeze({
  no_longer_found: 'A scan since then read the repository in full, under the same rules, and did not find it. That does not say why it went.',
  rules_changed: 'The latest scan read the repository in full under other rules, which do not report it: that does not say it was fixed.',
  not_seen: 'The latest scan did not read the repository in full, or is from before findings waived in the code were listed, or the source it comes from was not asked or did not answer, so it is not said to be fixed.'
});
export const resolvedSentence = (state: ResolvedState): string => RESOLVED_SENTENCES[state];
/* "Verified resolved" is the word of the first page's lifecycle, whose rule is stricter: of two results, one after the other, that can be compared. */
const RESOLVED_LABELS: Readonly<Record<ResolvedState, string>> = Object.freeze({
  no_longer_found: 'No longer found', rules_changed: 'Not reported by the rules now', not_seen: 'Not seen by the latest scan'
});
export const resolvedLabel = (state: ResolvedState): string => RESOLVED_LABELS[state];
/* The whole days a finding stood, from its first sighting to the scan that no longer found it; null when none has said so. */
export function stoodDays(one: Resolved): number | null {
  const days = one.notFoundAt === null ? Number.NaN : (Date.parse(one.notFoundAt) - Date.parse(one.firstSeen)) / DAY_MS;
  return Number.isFinite(days) && days >= 0 ? Math.floor(days) : null;
}

/*
 * Said when the address names a finding ("assetId/findingId") that is not listed, so a link that opens nothing says
 * so: no longer in its repository's latest result when the plane lists it so, else not among those listed, which may be
 * past the first the service returned. No other reason is given, as none is known.
 */
export function unlistedText(standing: Standing, key: string): string {
  const gone = standing.resolved.find(one => `${one.assetId}/${one.findingId}` === key);
  if (gone) return `The finding this address names is not in its repository's latest result, so it is not opened here. ${RESOLVED_SENTENCES[gone.state]}`;
  const cut = standing.trackedTruncated ? ' The service returned only its first findings, most severe first, so it may be past them.' : '';
  return `The finding this address names is not among the findings listed here, so nothing is opened.${cut}`;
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
const TREND_LABELS: Readonly<Record<Trend, string>> = Object.freeze({
  new: 'New', first_reported: 'First reported', returned: 'Reappeared', persisting: 'Persisting', first_scan: 'First scan'
});
export const trendLabel = (trend: Trend): string => TREND_LABELS[trend];

/* How a finding was reached, in a sentence a reader can weigh. */
const KIND_SENTENCES: Readonly<Record<EvidenceKind, string>> = Object.freeze({
  fact: 'A fact the file states: the rule matched what is written there.',
  pattern: 'A pattern: the code has the shape of the weakness. No flow into it was traced.',
  traced: 'A traced flow: input was followed from where it enters to where it is used.',
  surface: 'An endpoint: the surface map found a route and how it is guarded.'
});
export const kindSentence = (kind: EvidenceKind): string => KIND_SENTENCES[kind];
/* The scanned repository's own word that a finding is to be passed over. It could be written by whoever wrote the weakness. */
const WAIVED_IN: Readonly<Record<WaivedBy, string>> = Object.freeze({ source: 'A note in the scanned code (nv-audit-ignore) waives this rule here.', policy: 'The repository\'s own policy file waives this.' });
export const waivedSentence = (by: WaivedBy): string => `${WAIVED_IN[by]} That decides nothing here: the finding is open until you decide about it.`;
/*
 * What stops a lead being confirmed, as the engine wrote it, with one wording made honest. The tracer counts any earlier
 * test that mentions the value as a guard, whichever branch it takes (an equality, includes, startsWith...), so the
 * line it names may be no security check at all: the page says a check there may guard this, to be validated.
 * GUARDED: "A test on the value runs first (src/files.ts:12); whether it rejects every unsafe value decides this."
 * matches; "A guard may cover this from src/app.ts" does not.
 * https://regex101.com/?flavor=javascript&regex=%5EA%20test%20on%20the%20value%20runs%20first%20%5C((.%2B)%3A(%5Cd%2B)%5C)%3B%20whether%20it%20rejects%20every%20unsafe%20value%20decides%20this%5C.%24&testString=A%20test%20on%20the%20value%20runs%20first%20(src%2Ffiles.ts%3A12)%3B%20whether%20it%20rejects%20every%20unsafe%20value%20decides%20this.
 */
const GUARDED = /^A test on the value runs first \((.+):(\d+)\); whether it rejects every unsafe value decides this\.$/;
export function blockerText(blocker: string): string {
  const guard = GUARDED.exec(blocker);
  if (!guard) return blocker;
  return `A check on line ${guard[2]} (${guard[1]}) may guard this — validate it. Any earlier test that mentions the value counts here, whichever branch it takes, so that line may not be a security check at all.`;
}
const ROLE_LABELS: Readonly<Record<StepRole, string>> = Object.freeze({ entrypoint: 'Enters', propagation: 'Passes', sink: 'Used' });
export const roleLabel = (role: StepRole): string => ROLE_LABELS[role];
const AUTH_LABELS: Readonly<Record<string, string>> = Object.freeze({
  guarded: 'Guarded', open: 'No guard found', unknown: 'Guard not determined', platform: 'Guarded by the platform'
});
export const authLabel = (auth: string): string => AUTH_LABELS[auth] ?? auth;

/* How a finding's advisory binding is said: its words, its look, a sentence, and the advisories to list. */
export interface AdvisoryBindingView { readonly label: string; readonly look: Look; readonly sentence: string; readonly advisories: readonly BoundAdvisory[] }
const BOUND: Look = Object.freeze({ tone: 'good', glyph: 'check' });
const SHORT_OF_BOUND: Look = Object.freeze({ tone: 'warning', glyph: 'alert' });
const NOT_BOUND: Look = Object.freeze({ tone: 'neutral', glyph: 'dash' });
const BINDING_WORDS: Readonly<Record<AdvisoryBinding, { readonly label: string; readonly look: Look; readonly sentence: string }>> = Object.freeze({
  not_applicable: { label: 'Not applicable', look: NOT_BOUND, sentence: 'This finding was published without an advisory id for a package version, so there was nothing to check.' },
  unasked: { label: 'Not asked', look: NOT_BOUND, sentence: 'No lookup of this scan asked about this package version, so the advisories the engine named were not checked.' },
  stale: {
    label: 'Earlier attempt only', look: NOT_BOUND,
    sentence: 'Only an earlier attempt of this scan asked about this package version. The attempt that published the finding did not, and an earlier answer is not used.'
  },
  unavailable: { label: 'Unavailable', look: SHORT_OF_BOUND, sentence: 'This scan asked about the package version and got no answer, so the advisories the engine named were not checked.' },
  checked: { label: 'Checked, not confirmed', look: SHORT_OF_BOUND, sentence: 'This scan\'s lookups answered, but did not confirm every advisory or CVE the engine named.' },
  verified: { label: 'Verified by this scan\'s lookups', look: BOUND, sentence: 'Every advisory and CVE the engine named was named by this scan\'s own lookups.' }
});
/*
 * The binding as the page says it, or null for a finding published before bindings were kept, which says nothing. Only
 * a checked or verified binding lists advisories: the store keeps none for the others, and nothing else is shown as named.
 */
export function advisoryBindingView(finding: Pick<Tracked, 'advisoryBinding' | 'advisories'>): AdvisoryBindingView | null {
  const binding = finding.advisoryBinding;
  if (binding === null) return null;
  return { ...BINDING_WORDS[binding], advisories: binding === 'checked' || binding === 'verified' ? finding.advisories : [] };
}
/*
 * A binding in the words an export uses: the advisories were checked, were not, or there was nothing to check. Not
 * recorded is a finding published before bindings were kept: it is never written as checked, nor as clear.
 */
export type AdvisoryCheck = 'checked' | 'not_checked' | 'nothing_to_check' | 'not_recorded';
const CHECKS: Readonly<Record<AdvisoryBinding, AdvisoryCheck>> = Object.freeze({
  not_applicable: 'nothing_to_check', unasked: 'not_checked', stale: 'not_checked', unavailable: 'not_checked', checked: 'checked', verified: 'checked'
});
/* An advisory as listed: its id, and its CVE when the scan's own record of it named one. */
export const advisoryText = (advisory: BoundAdvisory): string => (advisory.cve ? `${advisory.id} (${advisory.cve})` : advisory.id);

/* A CWE's page at MITRE, or null when the id is not one. */
export function cweUrl(cwe: string): string | null {
  /* A CWE id: matches "CWE-89", refuses "CWE89" and "CWE-123456".
     https://regex101.com/?flavor=javascript&regex=%5ECWE-%28%5Cd%7B1%2C5%7D%29%24&testString=CWE-89%0ACWE89%0ACWE-123456 */
  const number = /^CWE-(\d{1,5})$/.exec(cwe)?.[1];
  return number ? `https://cwe.mitre.org/data/definitions/${number}.html` : null;
}

/*
 * How sure the engine is, apart from how severe: a confirmed finding was proved from what the scan read; one that
 * needs validation is a lead the engine could not settle, whatever its severity.
 */
export const VERDICTS = Object.freeze(['confirmed', 'needs-validation'] as const);
export type Verdict = (typeof VERDICTS)[number];

/* One severity, or two of the three: a figure may count both, and leads to a list of both. */
export const SEVERITY_CHOICES = Object.freeze([...SEVERITIES, 'critical,serious', 'critical,warning', 'serious,warning'] as const);
type SeverityChoice = (typeof SEVERITY_CHOICES)[number];
export const severityChoice = (severities: readonly Severity[]): SeverityChoice | 'all' => SEVERITY_CHOICES.find(one => one === severities.join(',')) ?? 'all';
export const severityChoiceLabel = (choice: SeverityChoice): string => {
  const [first, second] = SEVERITIES.filter(one => choice.split(',').includes(one)).map(severityLabel);
  return second ? `${first} and ${second.toLowerCase()}` : `${first}`;
};

export interface Filters {
  readonly query: string;
  readonly severity: SeverityChoice | 'all';
  readonly verdict: Verdict | 'all';
  readonly status: Status | 'all';
  readonly trend: Trend | 'all';
  readonly due: DueState | 'all';
  readonly assetId: string | 'all';
  readonly category: string | 'all';
}
export const NO_FILTERS: Filters = Object.freeze({ query: '', severity: 'all', verdict: 'all', status: 'open', trend: 'all', due: 'all', assetId: 'all', category: 'all' });
/* Whether the filters let fewer than every finding through: any word, or any choice but 'all' (the page opens on open ones). */
export const narrows = (filters: Filters): boolean => filters.query.trim() !== ''
  || [filters.severity, filters.verdict, filters.status, filters.trend, filters.due, filters.assetId, filters.category].some(one => one !== 'all');

/* The findings the filters let through, in the service's order (most severe first); what is due is told at `now`. */
export function filterFindings(standing: Standing, filters: Filters, now: Date): readonly Tracked[] {
  /* Words split on runs of white space: "sql  injection" is two words; "sql" is one.
     https://regex101.com/?flavor=javascript&regex=%5Cs%2B&testString=sql%20%20injection%0Asql */
  const words = filters.query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const severities = filters.severity.split(',');
  return standing.tracked.filter(one => (filters.severity === 'all' || severities.includes(one.severity))
    && (filters.verdict === 'all' || one.verdict === filters.verdict)
    && (filters.status === 'all' || statusOf(one) === filters.status)
    && (filters.trend === 'all' || one.trend === filters.trend)
    && (filters.due === 'all' || dueStateOf(standing, one, now) === filters.due)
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
/* Those with a finding that is listed, and the one the list is narrowed to whether it has one or not: a filter that is in force is always shown and can be undone. */
export function repositoryChoices({ tracked, assets }: Pick<Standing, 'tracked' | 'assets'>, narrowed: string): ReturnType<typeof assetChoices> {
  const choices = assetChoices(tracked);
  if (narrowed === NO_FILTERS.assetId || choices.some(one => one.assetId === narrowed)) return choices;
  return [...choices, { assetId: narrowed, fullName: assets.find(one => one.assetId === narrowed)?.fullName ?? 'The repository in the address' }];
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
  readonly rulesChanged: number;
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
    notSeen: standing.resolved.filter(one => one.state === 'not_seen').length,
    rulesChanged: standing.resolved.filter(one => one.state === 'rules_changed').length,
    resolved: standing.resolved.filter(one => one.state === 'no_longer_found').length
  };
}

/*
 * Open findings that a scan before could have seen, so whether each is new can be said of it. A first scan's findings
 * are first sightings, and one first reported after a partial scan or one under other rules may have been there: counted
 * as not new, they would claim a comparison that was never made.
 */
const NOT_COMPARED: ReadonlySet<Trend> = new Set(['first_scan', 'first_reported']);
export const comparableOpen = (standing: Standing): number =>
  standing.tracked.filter(one => statusOf(one) === 'open' && !NOT_COMPARED.has(one.trend)).length;
/*
 * How many open findings a repository's result has that no result before it had. Null where that is not known, which is not none: no finding of it
 * was compared, the answer has not all of them, or there is none that is new and an open one that came back or was first reported by other rules.
 */
export function newOpenOf(standing: Standing, assetId: string): number | null {
  const own = standing.tracked.filter(one => one.assetId === assetId);
  if (!own.some(one => !NOT_COMPARED.has(one.trend)) || shortAssets(standing).includes(assetId)) return null;
  const open = own.filter(one => statusOf(one) === 'open');
  return open.filter(one => one.trend === 'new').length || (open.every(one => one.trend === 'persisting') ? 0 : null);
}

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

/* ---- Days to act ------------------------------------------------------------------ */

/*
 * Kepler's days (DEFAULT_SLA, apps/api/src/modules/kepler/domain/code-audit-policy.ts), which apply to a repository whose
 * result names none. The page may not import the server, so test/standing-model.test.js pins the two equal.
 */
const CRITICAL_DAYS = 7;
const SERIOUS_DAYS = 30;
const WARNING_DAYS = 90;
export const DEFAULT_SLA: Readonly<Record<Severity, number>> = Object.freeze({ critical: CRITICAL_DAYS, serious: SERIOUS_DAYS, warning: WARNING_DAYS });
/*
 * The days a repository's open findings run on, from its latest result, and whose; null where the result names none --
 * it was published before days were kept, or did not read the repository's audit policy file -- so its days are not
 * known. Null when the answer holds no result of it.
 */
export interface Clock { readonly sla: Sla | null }
export function clockOf(standing: Standing, assetId: string): Clock | null {
  const sla = standing.assets.find(one => one.assetId === assetId)?.latestSucceeded?.coverage.sla;
  return sla === undefined ? null : { sla };
}

/*
 * Where an open finding stands against its day: past it, near it, or neither; none when it is decided, or its days are
 * not known. Near is Kepler's own (clockOf, the same file): the last quarter of the window, at most a week and at least
 * a day; test/standing-model.test.js pins it equal too.
 */
export const DUE_STATES = Object.freeze(['overdue', 'due_soon', 'on_track', 'none'] as const);
export type DueState = (typeof DUE_STATES)[number];
const DUE_LABELS: Readonly<Record<DueState, string>> = Object.freeze({ overdue: 'Overdue', due_soon: 'Due soon', on_track: 'On track', none: 'No day known or needed' });
export const dueLabel = (state: DueState): string => DUE_LABELS[state];
const SOON_SHARE = 4;
const SOON_MOST_DAYS = 7;
const soonDays = (days: number): number => Math.min(SOON_MOST_DAYS, Math.max(1, Math.ceil(days / SOON_SHARE)));

export interface Due {
  readonly dueAt: string; readonly overdue: boolean; readonly state: Exclude<DueState, 'none'>; readonly days: number; readonly source: ClockSource;
}
/* When an open finding is due: when it was first seen, plus its severity's days. Null when it is not open, or its days or first sighting are not known. */
export function dueOf(standing: Standing, finding: Tracked, now: Date): Due | null {
  const sla = statusOf(finding) === 'open' ? clockOf(standing, finding.assetId)?.sla : null;
  const seen = Date.parse(finding.firstSeen);
  if (!sla || !Number.isFinite(seen)) return null;
  const days = sla[finding.severity];
  const due = seen + days * DAY_MS;
  const left = due - now.getTime();
  const near = left <= soonDays(days) * DAY_MS ? 'due_soon' : 'on_track';
  return { dueAt: new Date(due).toISOString(), overdue: left < 0, state: left < 0 ? 'overdue' : near, days, source: sla.source };
}
export const dueStateOf = (standing: Standing, finding: Tracked, now: Date): DueState => dueOf(standing, finding, now)?.state ?? 'none';

/* Open findings past their day and near it, those whose day is not known (never counted as on time), and whose days they ran on. */
export interface Overdue { readonly overdue: number; readonly soon: number; readonly unknown: number; readonly sources: readonly ClockSource[] }
export function overdueOf(standing: Standing, now: Date): Overdue {
  const dues = standing.tracked.filter(one => statusOf(one) === 'open').map(one => dueOf(standing, one, now));
  const known = dues.filter((one): one is Due => one !== null);
  const sources = CLOCK_SOURCES.filter(source => known.some(one => one.source === source));
  return { overdue: known.filter(one => one.overdue).length, soon: known.filter(one => one.state === 'due_soon').length, unknown: dues.length - known.length, sources };
}

const daysText = (sla: Readonly<Record<Severity, number>>): string => SEVERITIES.map(severity => `${severityLabel(severity).toLowerCase()} ${sla[severity]}`).join(', ');
/* Whose days a due date is on: the repository's audit policy file, or the defaults, with the days. */
export function clockText(sla: Sla): string {
  if (sla.source === 'repository') return `the repository's audit policy file: ${daysText(sla)} days`;
  return `the default days${sla.source === 'invalid' ? ', as its audit policy file could not be read' : ''}: ${daysText(sla)}`;
}
/* Whose days an overdue count is on, said with it. */
export function clocksText(sources: readonly ClockSource[]): string {
  const own = sources.includes('repository');
  if (own && sources.length > 1) return "on each repository's audit policy file, or the default days where it sets none";
  return own ? "on the repositories' audit policy files" : 'on the default days';
}
/* Why a repository's result gives no due date. */
export const UNNAMED_DAYS = "Its latest result names no days: it was published before days were kept, or did not read the repository's audit policy file. "
  + `Where a repository sets none, the default days apply (${daysText(DEFAULT_SLA)}).`;

/* ---- Decisions ------------------------------------------------------------------- */

export const REASON_MAX = 1000;
export const ACCEPT_MAX_DAYS = 366;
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

/* A spreadsheet cell: quoted, and a leading formula character neutralised so a spreadsheet does not run it. */
export function csvCell(value: unknown): string {
  const text = value === null || value === undefined ? '' : String(value);
  /* A cell a spreadsheet would run: matches "=SUM(A1)" and "@cmd", refuses "SUM".
     https://regex101.com/?flavor=javascript&regex=%5E%5B%3D%2B%5C-%40%5Ct%5Cr%5D&testString=%3DSUM%28A1%29%0A%40cmd%0ASUM */
  const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  /* Every double quote, doubled inside the quoted cell: 'say "hi"' becomes 'say ""hi""'; 'say hi' holds none.
     https://regex101.com/?flavor=javascript&regex=%22&testString=say%20%22hi%22%0Asay%20hi&flags=g */
  return `"${safe.replace(/"/g, '""')}"`;
}

/*
 * What every export says of a finding beside the finding itself, from one place, so JSON, CSV and SARIF give the same
 * day, the same days and the same word for whether its advisories were checked.
 */
export interface FindingFacts {
  readonly dueAt: string | null; readonly dueState: DueState; readonly daysToAct: number | null; readonly daysSource: ClockSource | null;
  readonly advisoryCheck: AdvisoryCheck; readonly advisoryIds: readonly string[];
}
export function findingFacts(standing: Standing, finding: Tracked, now: Date): FindingFacts {
  const due = dueOf(standing, finding, now);
  return {
    dueAt: due?.dueAt ?? null, dueState: due?.state ?? 'none', daysToAct: due?.days ?? null, daysSource: due?.source ?? null,
    advisoryCheck: finding.advisoryBinding === null ? 'not_recorded' : CHECKS[finding.advisoryBinding],
    advisoryIds: (advisoryBindingView(finding)?.advisories ?? []).map(one => one.id)
  };
}

/* New columns go after the last, so a reader that counts columns keeps its place. */
export const CSV_COLUMNS = Object.freeze([
  'severity', 'status', 'title', 'rule', 'category', 'cwe', 'owasp', 'asset', 'location', 'commit', 'trend', 'first_seen',
  'occurrences', 'verdict', 'evidence', 'engine', 'finding_id', 'decision_reason', 'accepted_until', 'scope',
  'scan_id', 'due_at', 'due_state', 'days_to_act', 'days_source', 'advisory_check', 'advisory_binding', 'advisories'
]);

/* What a findings export holds: those shown under the page's filters, or every finding the service returned. */
export type FindingsExportScope = 'shown' | 'all';
const FINDINGS_SCOPES: Readonly<Record<FindingsExportScope, string>> = Object.freeze({
  shown: 'findings only: those shown under the page\'s filters', all: 'findings only: every finding the service returned'
});
/* How many of the results counted are from before waived findings were listed. */
const withoutWaived = ({ assets }: Standing): number => assets.filter(one => isCounted(one) && one.latestSucceeded?.coverage.waived === false).length;
/* The CSV says what it holds in the row of each finding, so with none it cannot: what is then said beside its button; null where there is nothing to say. */
export function emptyCsvText(standing: Standing, findings: readonly Tracked[]): string | null {
  const without = withoutWaived(standing);
  return findings.length || !without ? null : `With no finding listed the CSV has no row. The JSON says that in ${repositories(without)}, ${WAIVED_OUT}`;
}
/* What an export holds, and that it is not all of it when the service's list was cut short, or when a result is from before waived findings were listed. */
function scopeWords(scope: FindingsExportScope, standing: Standing): string {
  const without = withoutWaived(standing);
  return `${FINDINGS_SCOPES[scope]}${standing.trackedTruncated ? ' (its list was cut short, most severe first, so some are missing)' : ''}`
    + (without ? ` (in ${repositories(without)}, ${WAIVED_OUT.slice(0, -1)})` : '');
}

export function toCsv(standing: Standing, findings: readonly Tracked[], scope: FindingsExportScope, now: Date): string {
  const rows = findings.map(one => ({ one, facts: findingFacts(standing, one, now) })).map(({ one, facts }) => [
    severityLabel(one.severity), statusLabel(statusOf(one)), one.title, one.ruleId, categoryLabel(one.category), one.evidence?.standards?.cwe ?? '',
    one.evidence?.standards?.owasp ?? '', one.fullName, locationOf(one) ?? '', one.commit, trendLabel(one.trend), one.firstSeen, one.occurrences,
    one.verdict, one.evidence?.kind ?? '', `Uranus ${one.engineVersion}`, one.findingId, one.disposition?.reason ?? '',
    one.disposition?.state === 'accepted_risk' ? one.disposition.expiresAt ?? '' : '', scopeWords(scope, standing),
    one.scanId, facts.dueAt, facts.dueState, facts.daysToAct, facts.daysSource, facts.advisoryCheck, one.advisoryBinding, facts.advisoryIds.join(' ')
  ].map(csvCell).join(','));
  return `${[CSV_COLUMNS.map(csvCell).join(','), ...rows].join('\r\n')}\r\n`;
}

/*
 * The findings as JSON (findings only): the standing as read, with what it is and when it was taken. Given the findings shown
 * under filters, it holds those alone, summarised alone, and leaves out what the latest scans did not see: its summary
 * has no count of them, as none was counted, rather than a nought.
 */
const UNSEEN_COUNTS: ReadonlySet<string> = new Set(['notSeen', 'rulesChanged', 'resolved']);
export function toEvidenceJson(standing: Standing, generatedAt: Date, shown: readonly Tracked[] | null = null): Record<string, unknown> {
  const held = shown ? { ...standing, tracked: shown, resolved: [] } : standing;
  const summary = summarise(held);
  return {
    schema: 'nebulavisory.findings/1',
    generatedAt: generatedAt.toISOString(),
    scope: shown
      ? scopeWords('shown', standing)
      : `${scopeWords('all', standing)}. What was assessed, finding or not, is the nebulavisory.assessment/1 export.`,
    assetsScanned: standing.assetsScanned,
    truncated: { findings: standing.trackedTruncated, notSeenInLatestScan: standing.resolvedTruncated },
    summary: shown ? Object.fromEntries(Object.entries(summary).filter(([key]) => !UNSEEN_COUNTS.has(key))) : summary,
    /* The rank in the evidence has no year and is of 2025. cweTop25 is each edition's, by name. */
    findings: held.tracked.map(one => ({ ...one, ...findingFacts(standing, one, generatedAt), cweTop25: top25Of(one.evidence?.standards?.cwe ?? '') })),
    ...(shown ? {} : { notSeenInLatestScan: standing.resolved })
  };
}
