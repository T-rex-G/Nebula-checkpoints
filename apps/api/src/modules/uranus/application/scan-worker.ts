/*
 * The code security worker (NX-5, ADR-113): Uranus 3.0.0, unchanged, run on
 * one commit of one repository the native control plane admitted.
 *
 * Separation. This process holds no provider credential and makes no call to
 * GitHub, a registry or an advisory database: it reads the tree and the blobs
 * only through the control plane's broker (loopback), which checks the scan's
 * authority, epoch and requester before every read and mints the repository
 * token itself. It presents the worker secret and, per scan, the lease token
 * the claim gave it. Nothing it reads is executed, installed or built: the
 * engine reads text. What it could not read or check is said in the coverage,
 * never left out: dependency advisories are not looked up here, symbolic
 * links and submodules are not followed, and files past the budget are not
 * read. Past the traced set, files are read a hundred to a request and
 * checked against the rules alone, within what the scan's budget has left,
 * until the time the analysis and the publication need: what the time cut
 * off is said as skipped for time, and the scan publishes what it read.
 *
 * It renews its lease while it works, at least three times a lease, and says
 * with each renewal how far it has got; when the broker says stop (cancelled,
 * fenced, out of time) or that the lease lapsed, it aborts the engine and
 * publishes nothing. The analysis runs on audit-worker.ts's thread, with an
 * empty environment, so the renewals keep their time while it works.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { setFlagsFromString } from 'node:v8';
import { auditRepository, type AuditProgress, type AuditReader } from './audit-repository.ts';
import { BUDGET, analyseOffThread, scanOffThread, type OffThreadOptions, type WorkerBudget } from './audit-worker.ts';
import type { AuditTransport } from '../client/advisory-lookup.ts';
import { isAnalysis, isScan, posted } from './worker-answers.ts';
import { LIMITS, selectFiles, type AuditLimits } from '../domain/audit-files.ts';
import { ENGINE } from '../domain/audit-catalog.ts';
import { standardsFor } from '../../posture/domain.ts';

/* What a broker call answers: its status and its JSON (or null). */
export interface BrokerAnswer {
  readonly status: number;
  readonly body: unknown;
}
export interface Broker {
  call(method: 'GET' | 'POST', path: string, lease: string | null, body?: unknown): Promise<BrokerAnswer>;
}

/* The control plane's own body bound: a publication is held under it. */
export const PUBLICATION_LIMIT_BYTES = 2 * 1024 * 1024 - 64 * 1024;
const SEVERITIES = Object.freeze(['critical', 'serious', 'warning']);
const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/* The broker over HTTP: loopback only, the secret in a header, a deadline on every call. */
export function createBroker(options: { readonly base: string; readonly secret: string; readonly timeoutMs?: number; readonly fetch?: typeof fetch }): Broker {
  const base = new URL(options.base);
  if (base.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname) || base.pathname !== '/') {
    throw new TypeError('The scan broker is reached on a loopback origin only');
  }
  if (options.secret.length < 32) throw new TypeError('The scan worker secret is too short');
  const send = options.fetch || fetch;
  return {
    async call(method, path, lease, body) {
      const headers: Record<string, string> = { 'x-nv-worker': options.secret };
      if (lease) headers['x-nv-lease'] = lease;
      if (body !== undefined) headers['content-type'] = 'application/json';
      const response = await send(new URL(path, base), {
        method, headers, redirect: 'error', signal: AbortSignal.timeout(options.timeoutMs || 30000),
        ...(body !== undefined ? { body: JSON.stringify(body) } : {})
      });
      const text = await response.text();
      let parsed: unknown = null;
      try { parsed = text ? JSON.parse(text) : null; } catch { parsed = null; }
      return { status: response.status, body: parsed };
    }
  };
}

/*
 * A finding's evidence (version 1): how Uranus came to it, in the engine's own
 * words and the places it names -- never a value or a line of the source. The
 * kind says what kind of reading it is: a fact the file states, a pattern, a
 * flow the tracer followed from an entry point to a sink, or an endpoint the
 * surface map found. The trace's places are held by the store to the files
 * the broker released to this attempt, and its lines to their length. The
 * subject is what a dependency or credential finding is about (a package and
 * version, a credential's kind), never the credential.
 */
export const EVIDENCE_VERSION = 1;
export const TRACE_STEPS = 32;
const EVIDENCE_KINDS = Object.freeze(['fact', 'pattern', 'traced', 'surface']);
const STEP_ROLES = Object.freeze(['entrypoint', 'propagation', 'sink']);
const REACH_AUTH = Object.freeze(['guarded', 'unknown', 'open', 'platform']);
export interface TraceStep {
  readonly path: string;
  readonly line: number;
  readonly role: string;
  readonly note: string;
}
export interface FindingEvidence {
  readonly v: number;
  readonly kind: string;
  readonly trace: readonly TraceStep[];
  readonly traceTruncated?: boolean;
  readonly reach?: { readonly method: string; readonly route: string | null; readonly auth: string; readonly framework: string | null };
  readonly origin?: string;
  readonly blocker?: string;
  readonly check?: string;
  readonly standards?: { readonly cwe: string; readonly cweName: string | null; readonly owasp: string | null; readonly owaspName: string | null; readonly top25: number | null };
  readonly subject?: Readonly<Record<string, string | boolean>>;
}

/* A finding as the control plane stores it: what the engine said, no source text. */
export interface FindingRow {
  readonly findingId: string;
  readonly ruleId: string;
  readonly category: string;
  readonly severity: string;
  readonly verdict: string;
  readonly title: string;
  readonly why: string;
  readonly fix: string;
  readonly path: string | null;
  readonly line: number | null;
  readonly evidence: FindingEvidence | null;
}

/*
 * The plane bounds text in UTF-8 bytes and refuses control characters in evidence (nv-authority-pg scans.rs,
 * Evidence::holds): one value that breaks either would refuse the whole publication, so every value is made
 * to keep the plane's rules here, before it leaves.
 */
const encoder = new TextEncoder();
const bytesOf = (text: string): number => encoder.encode(text).length;
/* The longest prefix of the text that fits in `max` UTF-8 bytes, cut between code points. */
function fitBytes(text: string, max: number): string {
  if (bytesOf(text) <= max) return text;
  return [...text].reduce((kept, char) => {
    const size = bytesOf(char);
    return kept.full || kept.used + size > max ? { ...kept, full: true } : { text: kept.text + char, used: kept.used + size, full: false };
  }, { text: '', used: 0, full: false }).text;
}
/* Control characters (Unicode category Cc): "a\tb" holds one at the tab; "a b" holds none. */
const CONTROL = /\p{Cc}/gu;
const HAS_CONTROL = /\p{Cc}/u;
const clip = (value: unknown, max: number): string => fitBytes(String(value ?? ''), max);
/* A short evidence text: control characters become spaces, then it is trimmed and fitted; nothing left is absent. */
function words(value: unknown, max: number): string | null {
  if (typeof value !== 'string') return null;
  return fitBytes(value.replace(CONTROL, ' ').trim(), max).trim() || null;
}
const noteOf = (value: unknown): string => fitBytes(String(value ?? '').replace(CONTROL, ' '), 200);
const lineOf = (value: unknown): number | null => (Number.isSafeInteger(value) && Number(value) >= 1 ? Number(value) : null);
/* A path is the file's identity: one the plane would refuse is left out, not altered. */
const pathOf = (value: unknown): string | null => (typeof value === 'string' && value && !HAS_CONTROL.test(value) && bytesOf(value) <= 4096 ? value : null);

function traceOf(value: unknown): { trace: TraceStep[]; truncated: boolean } {
  if (!Array.isArray(value)) return { trace: [], truncated: false };
  const steps = value.filter(isObject).flatMap(step => {
    const path = pathOf(step.path);
    const line = lineOf(step.line);
    const role = String(step.role);
    return path && line && STEP_ROLES.includes(role) ? [{ path, line, role, note: noteOf(step.note) }] : [];
  });
  return { trace: steps.slice(0, TRACE_STEPS), truncated: steps.length > TRACE_STEPS || steps.length < value.length };
}

/* The facts a dependency, licence or credential finding is about, each a short word or a flag. */
const SUBJECT_TEXT = Object.freeze({ package: 214, version: 128, ecosystem: 32, licence: 128, credential: 120, resembles: 214, fixed: 128 } as const);
function subjectOf(detail: unknown): Record<string, string | boolean> | null {
  if (!isObject(detail)) return null;
  const subject: Record<string, string | boolean> = {};
  for (const [key, max] of Object.entries(SUBJECT_TEXT)) {
    const said = words(detail[key], max);
    if (said) subject[key] = said;
  }
  for (const key of ['direct', 'dev']) if (typeof detail[key] === 'boolean') subject[key] = detail[key];
  return Object.keys(subject).length ? subject : null;
}

/* The most evidence the database keeps for one finding, as jsonb text (041), less a margin for how it is stored. */
export const EVIDENCE_TEXT_BUDGET = 16_384 - 1024;
/* jsonb's text is compact JSON with a space after each colon and each comma between members. */
function spacesOf(value: unknown): number {
  if (Array.isArray(value)) return value.reduce((sum: number, item: unknown) => sum + spacesOf(item), Math.max(0, value.length - 1));
  if (!isObject(value)) return 0;
  const members = Object.values(value);
  return members.reduce((sum: number, item: unknown) => sum + spacesOf(item), Math.max(0, members.length * 2 - 1));
}
export const jsonbBytes = (value: unknown): number => bytesOf(JSON.stringify(value)) + spacesOf(value);
/* Evidence over the budget drops its last trace steps, marked truncated, until it fits; if nothing fits, there is none. */
function fitted(evidence: FindingEvidence): FindingEvidence | null {
  if (jsonbBytes(evidence) <= EVIDENCE_TEXT_BUDGET) return evidence;
  if (!evidence.trace.length) return null;
  return fitted({ ...evidence, trace: evidence.trace.slice(0, -1), traceTruncated: true });
}

export function evidenceOf(finding: Record<string, unknown>): FindingEvidence | null {
  const kind = String(finding.evidence);
  if (!EVIDENCE_KINDS.includes(kind)) return null;
  const { trace, truncated } = traceOf(finding.trace);
  const reach = isObject(finding.reach) && REACH_AUTH.includes(String(finding.reach.auth))
    ? { method: words(finding.reach.method, 16) ?? 'ANY', route: words(finding.reach.route, 512), auth: String(finding.reach.auth), framework: words(finding.reach.framework, 64) }
    : null;
  /* Read from the rule, not from the finding: the labels are the catalogue's. */
  const known = standardsFor(String(finding.rule));
  const standards = known ? { cwe: known.cwe, cweName: known.cweName, owasp: known.owasp, owaspName: known.owaspName, top25: known.top25 ? known.top25.rank : null } : null;
  const origin = words(finding.source, 64);
  const blocker = words(finding.blocker, 600);
  const check = words(finding.check, 600);
  const subject = subjectOf(finding.detail);
  return fitted({
    v: EVIDENCE_VERSION, kind, trace,
    ...(truncated ? { traceTruncated: true } : {}),
    ...(reach ? { reach } : {}), ...(origin ? { origin } : {}), ...(blocker ? { blocker } : {}), ...(check ? { check } : {}),
    ...(standards ? { standards } : {}), ...(subject ? { subject } : {})
  });
}

/*
 * A committed credential's identity (SCR-001). The engine's id digests the
 * tokens of the finding's line, and an unquoted value (.env, YAML) is one of
 * them: the id would change with the secret, and anyone holding it could test
 * a guess offline. The published id is made from the rule, the path, the kind
 * of credential and its place among that file's credentials of that kind, in
 * line order -- never from the value. Rotating the secret keeps the finding,
 * and a repeated scan of the commit names it the same.
 */
const SECRET_RULE = 'SCR-001';
const SECRET_ID_VERSION = 'scr-v1';
const SECRET_ID_HEX = 24;
const byText = (a: string, b: string): number => Number(a > b) - Number(a < b);
function secretIds(findings: readonly Record<string, unknown>[]): Map<Record<string, unknown>, string> {
  const secrets = findings.filter(finding => finding.rule === SECRET_RULE)
    .sort((a, b) => byText(String(a.path ?? ''), String(b.path ?? '')) || (lineOf(a.line) ?? 0) - (lineOf(b.line) ?? 0));
  const ordinals = new Map<string, number>();
  const ids = new Map<Record<string, unknown>, string>();
  for (const finding of secrets) {
    const kind = isObject(finding.detail) ? String(finding.detail.credential ?? '') : '';
    const place = [SECRET_RULE, String(finding.path ?? ''), kind].join('\0');
    const ordinal = ordinals.get(place) || 0;
    ordinals.set(place, ordinal + 1);
    ids.set(finding, createHash('sha256').update(`${SECRET_ID_VERSION}\0${place}\0${ordinal}`).digest('hex').slice(0, SECRET_ID_HEX));
  }
  return ids;
}

export function findingRows(findings: readonly unknown[]): FindingRow[] {
  const rows: FindingRow[] = [];
  const secrets = secretIds(findings.filter(isObject));
  for (const finding of findings) {
    if (!isObject(finding)) continue;
    const severity = String(finding.severity);
    if (!SEVERITIES.includes(severity)) continue;
    const raw = String(finding.id ?? '');
    const findingId = secrets.get(finding) ?? (/^[A-Za-z0-9_-]{1,128}$/.test(raw) ? raw : createHash('sha256').update(raw).digest('hex'));
    const line = lineOf(finding.line);
    const path = typeof finding.path === 'string' && finding.path && bytesOf(finding.path) <= 4096 ? finding.path : null;
    rows.push({
      findingId, ruleId: clip(finding.rule, 128) || 'unknown', category: clip(finding.category, 64) || 'unknown', severity,
      verdict: clip(finding.verdict, 64) || 'unknown', title: clip(finding.title, 300) || clip(finding.rule, 300) || 'Finding',
      why: clip(finding.why, 4000), fix: clip(finding.fix, 4000), path, line, evidence: evidenceOf(finding)
    });
  }
  return rows;
}

/* What the scan covered, in numbers, and every reason it is not the whole commit. */
export interface ScanCoverage {
  readonly filesInTree: number;
  readonly eligible: number;
  readonly read: number;
  readonly unreadable: number;
  readonly skipped: Readonly<Record<string, number>>;
  readonly treeTruncated: boolean;
  readonly complete: boolean;
  readonly limits: readonly string[];
  /* The eligibility policy the classes are counted under, and the counts (below). */
  readonly policy?: { readonly name: string; readonly ruleset: string };
  readonly classes?: Readonly<Record<string, { readonly inTree: number; readonly released: number }>>;
  readonly ineligible?: Readonly<Record<string, number>>;
  /* How far the trace went: the files it followed, by language, and the files it cut, truncated or failed on. */
  readonly analysis?: AnalysisCounts;
}
export interface AnalysisCounts {
  readonly traced: Readonly<Record<(typeof TRACED_LANGUAGES)[number], number>>;
  readonly cut: number;
  readonly truncated: number;
  readonly failed: number;
}

/*
 * Coverage by class. Every path the tree lists falls in one class of the
 * engine's own selection (selectFiles, inside the ruleset digest), so the
 * policy is named by the ruleset: a selection that changes is a new policy.
 * For each eligible class, how many of its files the tree holds and how many
 * the broker released to this worker; for the rest, why they are not
 * eligible. Released is what the worker was given, not what the engine
 * concluded from it, and the broker keeps its own count beside these.
 */
export const COVERAGE_CLASSES = Object.freeze(['manifests', 'locks_and_pipelines', 'application_source', 'supporting_source', 'scripts_and_config'] as const);
export const COVERAGE_POLICY = Object.freeze({ name: 'uranus-selection', ruleset: ENGINE.ruleset });
const UNBOUNDED = Object.freeze({
  ...LIMITS, maxFiles: Number.MAX_SAFE_INTEGER, maxTotalBytes: Number.MAX_SAFE_INTEGER, maxFileBytes: Number.MAX_SAFE_INTEGER, maxOverflowFiles: 0, maxOverflowBytes: 0
});
export interface Observed {
  readonly entries: { readonly path: string; readonly sha: unknown; readonly size: unknown }[];
  readonly released: Set<string>;
  notFollowed: number;
}
export function classesOf(observed: Observed): Pick<ScanCoverage, 'policy' | 'classes' | 'ineligible'> {
  const selection = selectFiles(observed.entries, UNBOUNDED);
  const classes: Record<string, { inTree: number; released: number }> = Object.fromEntries(COVERAGE_CLASSES.map(name => [name, { inTree: 0, released: 0 }]));
  for (const entry of selection.selected) {
    const counted = classes[COVERAGE_CLASSES[entry.priority] || 'scripts_and_config'];
    if (!counted) continue;
    counted.inTree += 1;
    if (observed.released.has(String(entry.sha))) counted.released += 1;
  }
  const sizeUnknown = selection.skipped.oversize;
  const excluded = selection.skipped.excluded;
  return {
    policy: COVERAGE_POLICY,
    classes,
    ineligible: {
      excluded, size_unknown: sizeUnknown, not_followed: observed.notFollowed,
      unsupported: Math.max(0, observed.entries.length - selection.selected.length - excluded - sizeUnknown)
    }
  };
}

/*
 * The trace's own ledger (the engine's `engine.traced`): read files are not traced files. A trace the engine stopped at
 * its deadline or its heap ceiling, or left to a rules-only rerun, says which, and the scan is not complete.
 */
export const TRACED_LANGUAGES = Object.freeze(['javascript', 'python', 'go', 'java', 'php'] as const);
export const ANALYSIS_LIMITS: Readonly<Record<string, string>> = Object.freeze({ time: 'analysis_time_limit', memory: 'analysis_memory_limit' });
const countOf = (value: unknown): number => (Number.isSafeInteger(value) && Number(value) >= 0 ? Number(value) : 0);
function tracedOf(audit: unknown): { readonly counts: AnalysisCounts; readonly limit: string | null } | null {
  const traced = isObject(audit) && isObject(audit.engine) && isObject(audit.engine.traced) ? audit.engine.traced : null;
  if (!traced) return null;
  const counts = {
    traced: Object.fromEntries(TRACED_LANGUAGES.map(language => [language, countOf(traced[language])])) as AnalysisCounts['traced'],
    cut: countOf(traced.cut), truncated: countOf(traced.truncated), failed: countOf(traced.failed)
  };
  return { counts, limit: typeof traced.limit === 'string' && Object.hasOwn(ANALYSIS_LIMITS, traced.limit) ? ANALYSIS_LIMITS[traced.limit] ?? null : null };
}

export function coverageOf(audit: unknown, notFollowed: Readonly<Record<string, number>>): ScanCoverage {
  const coverage = isObject(audit) && isObject(audit.coverage) ? audit.coverage : {};
  const trace = tracedOf(audit);
  const skipped: Record<string, number> = {};
  if (isObject(coverage.skipped)) for (const [reason, value] of Object.entries(coverage.skipped)) if (countOf(value)) skipped[reason] = countOf(value);
  for (const [reason, value] of Object.entries(notFollowed)) if (countOf(value)) skipped[reason] = (skipped[reason] || 0) + countOf(value);
  const treeTruncated = coverage.treeTruncated === true;
  const unreadable = countOf(coverage.unreadable);
  const limits: string[] = [];
  if (treeTruncated) limits.push('tree_truncated');
  for (const reason of Object.keys(skipped).sort()) limits.push(`skipped_${reason}`);
  if (unreadable) limits.push('unreadable_files');
  if (trace?.limit) limits.push(trace.limit);
  /* This slice asks no registry or advisory database: dependencies are inventoried, not checked. */
  limits.push('dependency_advisories_not_checked');
  return {
    filesInTree: countOf(coverage.filesInTree), eligible: countOf(coverage.eligible), read: countOf(coverage.read), unreadable,
    skipped, treeTruncated,
    /*
     * Complete only over a whole tree, every entry followed, something read when there was anything to read (the broker
     * refuses less), and a trace no limit stopped.
     */
    complete: coverage.complete === true && !Object.keys(notFollowed).some(reason => countOf(notFollowed[reason]) > 0)
      && (countOf(coverage.read) > 0 || countOf(coverage.filesInTree) === 0) && !trace?.limit,
    limits,
    ...(trace && { analysis: trace.counts })
  };
}

/* The engine this worker runs, as it declares it at claim and at publication: the broker refuses any other. */
const DECLARED = Object.freeze({ name: ENGINE.name, version: ENGINE.version, ruleset: ENGINE.ruleset });

/* The publication under the bound: the least severe findings are held back first, and the coverage says so. */
export function boundPublication(findings: readonly FindingRow[], coverage: ScanCoverage, limit = PUBLICATION_LIMIT_BYTES): { findings: FindingRow[]; coverage: ScanCoverage } {
  const kept = [...findings].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const size = (rows: readonly FindingRow[], cover: ScanCoverage): number =>
    Buffer.byteLength(JSON.stringify({ engine: DECLARED, findings: rows, coverage: cover }));
  let held = false;
  while (kept.length && size(kept, coverage) > limit) { kept.pop(); held = true; }
  return { findings: kept, coverage: held ? { ...coverage, complete: false, limits: [...coverage.limits, 'findings_truncated'] } : coverage };
}

/*
 * The component inventory the engine listed (ADR-114 §1), as the broker keeps it: each package version with the manifest
 * or lockfile that named it, only those whose file the broker released to this run, in the engine's order, at most
 * MAX_COMPONENTS and under the publication's bound. `listed` is what the engine counted before any bound, so what is held
 * back shows. Nothing is looked up: the advisories stay unchecked.
 */
export const MAX_COMPONENTS = 5000;
export interface ComponentRow {
  readonly ecosystem: string;
  readonly name: string;
  readonly version: string;
  readonly purl: string | null;
  readonly source: string;
  readonly direct: boolean;
  readonly dev: boolean;
  readonly path: string;
}
const COMPONENT_ECOSYSTEMS: ReadonlySet<string> = new Set(['npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget']);
const COMPONENT_SOURCES: ReadonlySet<string> = new Set(['lock', 'pin', 'range']);
const NAME_MAX = 256;
const VERSION_MAX = 128;
const PURL_REST_MAX = 600;
/* Printable ASCII, no space (044's names): matches "express", "@scope/pkg", "group:artifact"; rejects "two words", "naïve", "". */
const PRINTABLE = /^[!-~]+$/;
/* Printable ASCII, inner spaces only (044's versions, a range's): matches "4.17.1", ">=1.0, <2"; rejects " 1.0", "1.0 ", "1.0\t". */
const VERSION_TEXT = /^[!-~](?:[ -~]*[!-~])?$/;
function componentRow(value: unknown, released: ReadonlySet<string>): ComponentRow | null {
  if (!isObject(value)) return null;
  const { ecosystem, name, version, purl, source } = value;
  if (typeof ecosystem !== 'string' || !COMPONENT_ECOSYSTEMS.has(ecosystem) || typeof source !== 'string' || !COMPONENT_SOURCES.has(source)) return null;
  if (typeof name !== 'string' || name.length > NAME_MAX || !PRINTABLE.test(name)) return null;
  if (typeof version !== 'string' || version.length > VERSION_MAX || !VERSION_TEXT.test(version)) return null;
  const packageUrl = typeof purl === 'string' && purl.startsWith('pkg:') && purl.length - 4 <= PURL_REST_MAX && PRINTABLE.test(purl.slice(4)) ? purl : null;
  const path = pathOf(value.path);
  if (!path || !released.has(path)) return null;
  return { ecosystem, name, version, purl: packageUrl, source, direct: value.direct === true, dev: value.dev === true, path };
}
/* The paths of the tree whose text the broker released to this run (`released` holds their blob ids). */
export const releasedPaths = (observed: Observed): Set<string> =>
  new Set(observed.entries.filter(entry => observed.released.has(String(entry.sha))).map(entry => entry.path));
export function componentInventory(audit: unknown, released: ReadonlySet<string>, limit = PUBLICATION_LIMIT_BYTES): { listed: number; components: ComponentRow[] } {
  const engine = isObject(audit) && Array.isArray(audit.components) ? audit.components : [];
  const listed = Math.max(engine.length, countOf(isObject(audit) ? audit.componentsTruncated : 0));
  const components: ComponentRow[] = [];
  /* The body's own bytes, then each row's and its comma. */
  let bytes = Buffer.byteLength(JSON.stringify({ listed, components: [] }));
  for (const value of engine) {
    if (components.length >= MAX_COMPONENTS) break;
    const row = componentRow(value, released);
    if (!row) continue;
    bytes += Buffer.byteLength(JSON.stringify(row)) + 1;
    if (bytes > limit) break;
    components.push(row);
  }
  return { listed, components };
}

/*
 * A 409 from the broker, read: the lease ran out before this step (lapsed), or
 * the scan was cancelled, fenced or ran out of time (stopped). The plane says
 * which in the body's code.
 */
const LAPSED_CODE = 'SCAN_LEASE_LAPSED';
const STOPPED_CODE = 'SCAN_STOPPED';
type Halt = 'lapsed' | 'stopped';
const haltOf = (answer: BrokerAnswer): Halt => (isObject(answer.body) && answer.body.code === LAPSED_CODE ? 'lapsed' : 'stopped');
/* A broker's code for the log: an upper-case word it sent ("SCAN_STOPPED"), or the status ("HTTP_502") when it sent none ("Bad gateway"). */
const BROKER_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;
const codeOf = (answer: BrokerAnswer): string =>
  (isObject(answer.body) && typeof answer.body.code === 'string' && BROKER_CODE.test(answer.body.code) ? answer.body.code : `HTTP_${answer.status}`);

/*
 * Until when the reader asks for files past the traced set, by `now`'s clock: past it, it asks for none, and counts each it
 * did not ask for in `deferred`, so the analysis and the publication keep the time they need.
 */
export interface ReadWindow {
  readonly until: number;
  readonly now: () => number;
  deferred: number;
}
/* The most blobs one batched read names: the broker's own bound (nv-control-plane scans.rs, BATCH_BLOBS). */
export const MAX_TEXTS_PER_QUERY = 100;
/* The broker's answer to a batch whose blobs carry more than one batch may: nothing was reserved, so ask for fewer. */
const BATCH_TOO_LARGE = 413;

/* The reader Uranus reads through: the broker, and nothing else. */
export function brokerReader(broker: Broker, scanId: string, lease: string, commit: string, notFollowed: Record<string, number>, observed?: Observed, window?: ReadWindow): AuditReader {
  /* Each path's blob, as the tree listed it: a batch names blobs, never paths. */
  const shaOf = new Map<string, string>();
  const failed = (what: string, answer: BrokerAnswer): Error => {
    const halted = answer.status === 409 ? haltOf(answer) : null;
    const code = halted === 'lapsed' ? LAPSED_CODE : STOPPED_CODE;
    return Object.assign(new Error(`The broker refused the ${what} (${answer.status})`), { code: halted ? code : 'SOURCE_UNAVAILABLE' });
  };
  return {
    async resolveCommit() { return { ref: commit, commitSha: commit }; },
    async readTree() {
      const answer = await broker.call('GET', `/internal/scans/v1/${scanId}/tree`, lease);
      if (answer.status !== 200 || !isObject(answer.body)) throw failed('tree', answer);
      const entries = Array.isArray(answer.body.entries) ? answer.body.entries.filter(isObject).map(entry => ({ path: String(entry.path), sha: entry.sha, size: entry.size })) : [];
      const skipped = Array.isArray(answer.body.skipped) ? answer.body.skipped.filter(isObject).map(entry => ({ path: String(entry.path), reason: String(entry.reason) })) : [];
      for (const entry of skipped) notFollowed[entry.reason] = (notFollowed[entry.reason] || 0) + 1;
      for (const entry of entries) shaOf.set(entry.path, String(entry.sha));
      if (observed) {
        observed.entries.push(...entries);
        observed.notFollowed += skipped.length;
      }
      return { entries, skipped, truncated: answer.body.truncated === true };
    },
    async readBlob({ sha }) {
      const answer = await broker.call('GET', `/internal/scans/v1/${scanId}/blob/${String(sha)}`, lease);
      if (answer.status !== 200 || !isObject(answer.body)) throw failed('file', answer);
      if (typeof answer.body.text !== 'string') return {};
      if (observed) observed.released.add(String(sha));
      return { text: answer.body.text };
    },
    MAX_TEXTS_PER_QUERY,
    /*
     * Files past the traced set, a batch at a time: each path's text, or none where the broker gave none (not text, too
     * large, unavailable), which auditRepository counts as unreadable. A batch the broker found too large reserved nothing
     * and is answered as failed, so auditRepository asks again for half as many. Past the window nothing is asked.
     */
    async readBlobTexts({ paths }) {
      const texts: Map<string, { text: string }> & { failed?: boolean } = new Map();
      if (window && window.now() >= window.until) {
        window.deferred += paths.length;
        return texts;
      }
      const shas = [...new Set(paths.flatMap(filePath => shaOf.get(filePath) ?? []))];
      if (!shas.length) return texts;
      const answer = await broker.call('POST', `/internal/scans/v1/${scanId}/blobs`, lease, { shas });
      if (answer.status === BATCH_TOO_LARGE) return Object.assign(texts, { failed: true });
      if (answer.status !== 200 || !isObject(answer.body) || !Array.isArray(answer.body.blobs)) throw failed('files', answer);
      const given = new Map(answer.body.blobs.filter(isObject).flatMap(blob => (typeof blob.sha === 'string' && typeof blob.text === 'string' ? [[blob.sha, blob.text] as const] : [])));
      for (const filePath of paths) {
        const sha = shaOf.get(filePath);
        const text = sha === undefined ? undefined : given.get(sha);
        if (sha === undefined || text === undefined) continue;
        texts.set(filePath, { text });
        if (observed) observed.released.add(sha);
      }
      return texts;
    }
  };
}

/*
 * auditRepository reads past the traced set only when it is given a query transport, which it hands to readBlobTexts. The
 * broker reader asks the broker itself and never uses one: this turns the pass on, and refuses if anything calls it.
 */
const BROKER_QUERIES: AuditTransport = async () => { throw new Error('The broker reader asks the broker itself'); };

/*
 * What this attempt may read: the engine's own limits, within what the scan's budget has left. The broker charges every
 * attempt's reads to one budget and ends a scan that would pass it, so the claim says what is left (or, from a broker that
 * does not say, the whole budget). The traced set takes its share first; the files past it get the rest, up to their own
 * ceiling.
 */
export function readLimits(claim: Readonly<Record<string, unknown>>): AuditLimits {
  const budget = isObject(claim.budget) ? claim.budget : {};
  const left = (remaining: unknown, whole: unknown, fallback: number): number => {
    if (typeof remaining === 'number' && Number.isSafeInteger(remaining) && remaining >= 0) return remaining;
    return Number(whole) > 0 ? Number(whole) : fallback;
  };
  const overflowFiles = LIMITS.maxOverflowFiles || 0;
  const overflowBytes = LIMITS.maxOverflowBytes || 0;
  const files = left(claim.remainingFiles, budget.files, LIMITS.maxFiles + overflowFiles);
  const bytes = left(claim.remainingBytes, budget.bytes, LIMITS.maxTotalBytes + overflowBytes);
  const maxFiles = Math.min(LIMITS.maxFiles, files);
  const maxTotalBytes = Math.min(LIMITS.maxTotalBytes, bytes);
  return { ...LIMITS, maxFiles, maxTotalBytes, maxOverflowFiles: Math.min(overflowFiles, files - maxFiles), maxOverflowBytes: Math.min(overflowBytes, bytes - maxTotalBytes) };
}

/*
 * The time an attempt keeps back from reading past the traced set: what the last batch of the rules, the analysis and its
 * rules-only run may each take on the analysis thread, and the publication.
 */
const PUBLISH_MS = 30_000;
export const readingReserveMs = (budget: WorkerBudget = BUDGET): number => budget.rulesMs + budget.hardMs + budget.fallbackMs + PUBLISH_MS;

/*
 * The analysis thread's bounds for a scan. The interactive audit traces for BUDGET.traceMs; a scan has a clock of its own,
 * shared by its attempts, so it traces until what is left of it (`leftMs`, when the analysis starts), less what the rest of
 * the analysis may take after the trace (the interactive audit's own allowance, hardMs - traceMs), a rules-only rerun and
 * the publication: the reading window above keeps at least the interactive audit's time for it. The hard stop moves with the
 * trace. Tracing also stops past SCAN_TRACE_HEAP_SHARE of the heap cap, below the interactive share: measured on the whole
 * host at 0.15 CPU and 512 MiB, see docs. Either stop is the engine's, and the coverage names it (ANALYSIS_LIMITS).
 */
export const SCAN_TRACE_HEAP_SHARE = 0.7;
/*
 * On a small host the share is lower. Measured on the whole host (plane, server, worker) scanning d7191f85: at 512 MiB a
 * share of 0.6 or 0.7 was killed for memory at 0.5 CPU, while 0.35 published at 0.15 and 0.5 CPU with the trace stopped for
 * memory and said so; at 1 GiB, 0.7 traced every file at a peak of 594 MiB. Unknown memory is taken as not small.
 */
export const SMALL_HOST_TRACE_HEAP_SHARE = 0.35;
export const SMALL_HOST_BYTES = 640 * 1024 * 1024;
export function traceHeapShareFor(memoryBytes: number | null): number {
  return memoryBytes !== null && memoryBytes <= SMALL_HOST_BYTES ? SMALL_HOST_TRACE_HEAP_SHARE : SCAN_TRACE_HEAP_SHARE;
}
export function scanBudget(leftMs: number, base: WorkerBudget = BUDGET, memoryBytes: number | null = null): WorkerBudget {
  const afterTrace = base.hardMs - base.traceMs;
  const traceMs = Math.max(0, Math.floor(leftMs) - afterTrace - base.fallbackMs - PUBLISH_MS);
  return Object.freeze({ ...base, traceMs, hardMs: traceMs + afterTrace, traceHeapShare: Math.min(base.traceHeapShare, traceHeapShareFor(memoryBytes)) });
}
/* The host's memory, from the variable the host sets, or null. */
export function memoryOf(env: NodeJS.ProcessEnv): number | null {
  const value = Number(env.NV_SCAN_MEMORY_BYTES);
  return Number.isSafeInteger(value) && value > 0 ? value : null;
}

/* Files the time cut off are skipped for time, not unreadable: the broker was never asked for them. */
export const TIME_SKIP = 'time_budget';
export function cutByTime(audit: unknown, deferred: number): unknown {
  if (!deferred || !isObject(audit) || !isObject(audit.coverage)) return audit;
  const { coverage } = audit;
  const skipped = isObject(coverage.skipped) ? coverage.skipped : {};
  return { ...audit, coverage: { ...coverage, unreadable: Math.max(0, Number(coverage.unreadable) - deferred), skipped: { ...skipped, [TIME_SKIP]: deferred } } };
}

export type RunOutcome = 'idle' | 'published' | 'stopped' | 'lapsed' | 'failed' | 'refused';

/*
 * What the worker tells the broker with each renewal: one of four stages and,
 * while it counts files, how many of how many. Numbers and stage names only,
 * never a path. The engine's own stages and the analysis thread's are named
 * by the four; a stage the engine adds later is not sent until it is named.
 */
export const PROGRESS_STAGES = Object.freeze(['reading', 'analysing', 'scanning', 'publishing'] as const);
export type ProgressStage = typeof PROGRESS_STAGES[number];
export interface ScanProgress {
  readonly stage: ProgressStage;
  readonly done?: number;
  readonly total?: number;
}
/* The plane's bound on a count (nv-control-plane scans.rs, PROGRESS_COUNT_MAX). */
export const PROGRESS_COUNT_MAX = 1_000_000;
const STAGE_OF: Readonly<Record<string, ProgressStage>> = Object.freeze({
  resolving: 'reading', reading: 'reading', rules: 'scanning', patterns: 'scanning',
  queued: 'analysing', advisories: 'analysing', intel: 'analysing', analysing: 'analysing', publishing: 'publishing'
});
export function progressOf(stage: string, detail: Readonly<Record<string, unknown>> = {}): ScanProgress | null {
  const named = STAGE_OF[stage];
  if (!named) return null;
  const count = (value: unknown): number | null => (Number.isSafeInteger(value) && Number(value) >= 0 && Number(value) <= PROGRESS_COUNT_MAX ? Number(value) : null);
  const done = count(detail.done);
  const total = count(detail.total);
  return done !== null && total !== null && done <= total ? { stage: named, done, total } : { stage: named };
}

/*
 * How often the lease is renewed: the default, or a third of the lease the
 * claim gave, whichever is sooner, so two renewals can be lost before it
 * lapses. A lease never asks for more than one every MIN_HEARTBEAT_MS.
 */
export const DEFAULT_HEARTBEAT_MS = 20_000;
const MIN_HEARTBEAT_MS = 100;
const RENEWALS_PER_LEASE = 3;
const MS_PER_SECOND = 1000;
export function heartbeatEvery(leaseSeconds: unknown, base: number = DEFAULT_HEARTBEAT_MS): number {
  const lease = Number(leaseSeconds);
  if (!Number.isFinite(lease) || lease <= 0) return base;
  return Math.min(base, Math.max(MIN_HEARTBEAT_MS, Math.floor((lease * MS_PER_SECOND) / RENEWALS_PER_LEASE)));
}

/*
 * One line per thing a run reaches, for whoever runs the worker: the scan,
 * the outcome, a fixed code and the stage it had reached. Never a path, a
 * line of source, the lease or a secret.
 */
export interface RunLog {
  readonly event: 'scan-worker-finished' | 'scan-heartbeat-refused' | 'scan-heartbeat-failed' | 'scan-components-refused';
  readonly scanId: string;
  readonly outcome: RunOutcome | null;
  readonly code: string | null;
  readonly stage: ProgressStage | null;
}
const printLog = (line: RunLog): void => { console.log(JSON.stringify(line)); };

/*
 * How long this attempt may take: what the claim says is left of the scan's time, which every attempt shares from the
 * first one's start (the plane holds the budget to that clock), or, from a broker that does not say, the budget's
 * seconds, or the default. A scan whose time is spent has none: the attempt ends at once as over budget.
 */
const DEFAULT_SCAN_SECONDS = 600;
export function deadlineSeconds(claim: Readonly<Record<string, unknown>>): number {
  const remaining = claim.remainingSeconds;
  if (typeof remaining === 'number' && Number.isSafeInteger(remaining) && remaining >= 0) return remaining;
  const budgeted = isObject(claim.budget) ? Number(claim.budget.seconds) : Number.NaN;
  return budgeted > 0 ? budgeted : DEFAULT_SCAN_SECONDS;
}

/* Why a scan that failed on this side is ended: out of time, the source, or the engine. */
function endingOf(aborted: boolean, code: unknown): string {
  if (aborted) return 'budget_exceeded';
  if (code === 'SOURCE_UNAVAILABLE') return 'source_unavailable';
  return 'engine_error';
}

/* One scan: claim, read through the broker, analyse off the event loop, publish or end. */
export async function runOnce(deps: {
  readonly broker: Broker;
  readonly worker: string;
  readonly heartbeatMs?: number;
  readonly audit?: typeof auditRepository;
  /* How the analysis thread is made and bounded: audit-worker.ts's own, unless a test gives another. */
  readonly thread?: Pick<OffThreadOptions, 'spawn' | 'budget'>;
  readonly log?: (line: RunLog) => void;
  /* The clock the reading window is kept by: Date.now, unless a test gives another. */
  readonly now?: () => number;
  /* The host's memory in bytes, when known: a small host traces a smaller share of the thread's heap. */
  readonly memoryBytes?: number | null;
}): Promise<RunOutcome> {
  const { broker, worker } = deps;
  const claimed = await broker.call('POST', '/internal/scans/v1/claim', null, { worker, engine: DECLARED });
  if (claimed.status === 204) return 'idle';
  if (claimed.status === 409) return 'refused';
  if (claimed.status !== 200 || !isObject(claimed.body)) throw new Error(`The broker refused the claim (${claimed.status})`);
  const scanId = String(claimed.body.scanId);
  const lease = String(claimed.body.leaseToken);
  const commit = String(claimed.body.commit);
  const seconds = deadlineSeconds(claimed.body);
  const now = deps.now || Date.now;
  /* Past the traced set, files are read only until the time the analysis and the publication need. */
  const started = now();
  const ends = started + seconds * MS_PER_SECOND;
  const window: ReadWindow = { until: started + Math.max(0, seconds * MS_PER_SECOND - readingReserveMs(deps.thread?.budget)), now, deferred: 0 };
  const stop = new AbortController();
  const state: { halted: Halt | null; code: string | null; progress: ScanProgress | null; over: boolean } = { halted: null, code: null, progress: null, over: false };
  const log = deps.log || printLog;
  const say = (event: RunLog['event'], outcome: RunOutcome | null, code: string | null): void => {
    try { log({ event, scanId, outcome, code, stage: state.progress ? state.progress.stage : null }); } catch {}
  };
  const renew = setInterval(() => {
    broker.call('POST', `/internal/scans/v1/${scanId}/heartbeat`, lease, state.progress || undefined).then(answer => {
      /* A renewal still in flight when the run ended says nothing: the scan it renewed is over. */
      if (state.over) return;
      if (answer.status === 409 && !state.halted) {
        state.halted = haltOf(answer);
        state.code = codeOf(answer);
        say('scan-heartbeat-refused', state.halted, state.code);
        stop.abort();
      } else if (answer.status !== 200 && answer.status !== 409) say('scan-heartbeat-failed', null, codeOf(answer));
    }, () => { if (!state.over) say('scan-heartbeat-failed', null, 'BROKER_UNREACHABLE'); });
  }, heartbeatEvery(claimed.body.leaseSeconds, deps.heartbeatMs || DEFAULT_HEARTBEAT_MS));
  const notFollowed: Record<string, number> = {};
  const observed: Observed = { entries: [], released: new Set(), notFollowed: 0 };
  const limits = readLimits(claimed.body);
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(seconds * MS_PER_SECOND)]);
  const end = (reason: string) => broker.call('POST', `/internal/scans/v1/${scanId}/end`, lease, { reason }).catch(() => null);
  const finished = (outcome: RunOutcome, code: string | null): RunOutcome => { state.over = true; say('scan-worker-finished', outcome, code); return outcome; };
  const heard = (stage: string, detail?: Readonly<Record<string, unknown>>): void => { state.progress = progressOf(stage, detail) || state.progress; };
  const thread = { ...deps.thread, signal };
  try {
    const audit = await (deps.audit || auditRepository)({
      reader: brokerReader(broker, scanId, lease, commit, notFollowed, observed, window), scope: scanId, ref: commit, token: null, limits, signal,
      queryTransport: BROKER_QUERIES,
      /* Off the event loop, as the interactive audit runs it: the renewals above keep their time while the engine works. */
      analyser: async input => posted(await analyseOffThread(input, { ...thread, budget: scanBudget(ends - now(), deps.thread?.budget, deps.memoryBytes ?? null), onStage: stage => heard(stage) }), isAnalysis),
      scanner: async input => posted(await scanOffThread(input, thread), isScan),
      onProgress: (update: AuditProgress) => heard(update.stage, update)
    });
    if (state.halted) return finished(state.halted, state.code);
    const coverage = { ...coverageOf(cutByTime(audit, window.deferred), notFollowed), ...classesOf(observed) };
    const bounded = boundPublication(findingRows(Array.isArray(audit.findings) ? audit.findings : []), coverage);
    heard('publishing');
    /* The inventory first, under the same lease: a refusal of it is logged, and the findings are published all the same. */
    const inventoried = await broker.call('POST', `/internal/scans/v1/${scanId}/components`, lease, componentInventory(audit, releasedPaths(observed)));
    if (inventoried.status === 409) return finished(haltOf(inventoried), codeOf(inventoried));
    if (inventoried.status !== 200) say('scan-components-refused', null, codeOf(inventoried));
    const published = await broker.call('POST', `/internal/scans/v1/${scanId}/publish`, lease, { engine: DECLARED, ...bounded });
    if (published.status === 200) return finished('published', null);
    if (published.status === 409) return finished(haltOf(published), codeOf(published));
    await end('worker_failed');
    return finished('failed', 'worker_failed');
  } catch (error) {
    if (state.halted) return finished(state.halted, state.code);
    const code = isObject(error) ? error.code : undefined;
    if (code === LAPSED_CODE) return finished('lapsed', LAPSED_CODE);
    if (code === STOPPED_CODE) return finished('stopped', STOPPED_CODE);
    const reason = endingOf(signal.aborted, code);
    await end(reason);
    return finished('failed', reason);
  } finally {
    clearInterval(renew);
  }
}

/*
 * The analysis thread's heap. Node 26 does not apply a worker's own
 * maxOldGenerationSizeMb, and V8 sizes each isolate from
 * --max-old-space-size as it makes it: the host bounds this thread's heap
 * with that flag (scripts/genesis-host.js), and this sets it, for each
 * analysis thread made afterwards, to the budget audit-worker.ts also
 * watches. This thread's own heap keeps the bound it started with.
 */
export function sizeAnalysisThreads(heapMb: number = BUDGET.heapMb): void {
  setFlagsFromString(`--max-old-space-size=${heapMb}`);
}

/* The process: one scan at a time, until it is told to stop. */
export async function main(env: NodeJS.ProcessEnv = process.env): Promise<void> {
  const secretFile = env.NV_SCAN_WORKER_SECRET_FILE;
  if (!secretFile || !env.NV_SCAN_BROKER_URL) throw new Error('NV_SCAN_BROKER_URL and NV_SCAN_WORKER_SECRET_FILE are required');
  const broker = createBroker({ base: env.NV_SCAN_BROKER_URL, secret: readFileSync(secretFile, 'utf8').trim() });
  const worker = /^[A-Za-z0-9._:-]{1,64}$/.test(String(env.NV_SCAN_WORKER_NAME || '')) ? String(env.NV_SCAN_WORKER_NAME) : `worker-${process.pid}`;
  let running = true;
  const quit = (): void => { running = false; };
  process.once('SIGTERM', quit);
  process.once('SIGINT', quit);
  sizeAnalysisThreads();
  console.log(JSON.stringify({ event: 'scan-worker-started', worker, engine: ENGINE.version, ruleset: ENGINE.ruleset }));
  while (running) {
    let outcome: RunOutcome;
    try { outcome = await runOnce({ broker, worker, memoryBytes: memoryOf(env) }); } catch { outcome = 'idle'; }
    // A broker that will not run this engine or ruleset will not change its mind: stop, and say so.
    if (outcome === 'refused') throw new Error('The broker refused this engine or ruleset');
    if (outcome === 'idle' && running) await new Promise(resolve => setTimeout(resolve, 2000));
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch(error => { console.error(JSON.stringify({ event: 'scan-worker-refused', reason: String(error && error.message) })); process.exitCode = 1; });
}
