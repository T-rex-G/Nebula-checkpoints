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
 * read.
 *
 * It renews its lease while it works; when the broker says stop (cancelled,
 * fenced, out of time) it aborts the engine and publishes nothing.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { auditRepository, type AuditReader } from './audit-repository.ts';
import { LIMITS, selectFiles } from '../domain/audit-files.ts';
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

export function findingRows(findings: readonly unknown[]): FindingRow[] {
  const rows: FindingRow[] = [];
  for (const finding of findings) {
    if (!isObject(finding)) continue;
    const severity = String(finding.severity);
    if (!SEVERITIES.includes(severity)) continue;
    const raw = String(finding.id ?? '');
    const findingId = /^[A-Za-z0-9_-]{1,128}$/.test(raw) ? raw : createHash('sha256').update(raw).digest('hex');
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

export function coverageOf(audit: unknown, notFollowed: Readonly<Record<string, number>>): ScanCoverage {
  const coverage = isObject(audit) && isObject(audit.coverage) ? audit.coverage : {};
  const count = (value: unknown): number => (Number.isSafeInteger(value) && Number(value) >= 0 ? Number(value) : 0);
  const skipped: Record<string, number> = {};
  if (isObject(coverage.skipped)) for (const [reason, value] of Object.entries(coverage.skipped)) if (count(value)) skipped[reason] = count(value);
  for (const [reason, value] of Object.entries(notFollowed)) if (count(value)) skipped[reason] = (skipped[reason] || 0) + count(value);
  const treeTruncated = coverage.treeTruncated === true;
  const unreadable = count(coverage.unreadable);
  const limits: string[] = [];
  if (treeTruncated) limits.push('tree_truncated');
  for (const reason of Object.keys(skipped).sort()) limits.push(`skipped_${reason}`);
  if (unreadable) limits.push('unreadable_files');
  /* This slice asks no registry or advisory database: dependencies are inventoried, not checked. */
  limits.push('dependency_advisories_not_checked');
  return {
    filesInTree: count(coverage.filesInTree), eligible: count(coverage.eligible), read: count(coverage.read), unreadable,
    skipped, treeTruncated,
    /* Complete only over a whole tree, every entry followed, and something read when there was anything to read: the broker refuses less. */
    complete: coverage.complete === true && !Object.keys(notFollowed).some(reason => count(notFollowed[reason]) > 0)
      && (count(coverage.read) > 0 || count(coverage.filesInTree) === 0),
    limits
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

/* The reader Uranus reads through: the broker, and nothing else. */
export function brokerReader(broker: Broker, scanId: string, lease: string, commit: string, notFollowed: Record<string, number>, observed?: Observed): AuditReader {
  const failed = (what: string, status: number): Error => Object.assign(new Error(`The broker refused the ${what} (${status})`), { code: status === 409 ? 'SCAN_STOPPED' : 'SOURCE_UNAVAILABLE' });
  return {
    async resolveCommit() { return { ref: commit, commitSha: commit }; },
    async readTree() {
      const answer = await broker.call('GET', `/internal/scans/v1/${scanId}/tree`, lease);
      if (answer.status !== 200 || !isObject(answer.body)) throw failed('tree', answer.status);
      const entries = Array.isArray(answer.body.entries) ? answer.body.entries.filter(isObject).map(entry => ({ path: String(entry.path), sha: entry.sha, size: entry.size })) : [];
      const skipped = Array.isArray(answer.body.skipped) ? answer.body.skipped.filter(isObject).map(entry => ({ path: String(entry.path), reason: String(entry.reason) })) : [];
      for (const entry of skipped) notFollowed[entry.reason] = (notFollowed[entry.reason] || 0) + 1;
      if (observed) {
        observed.entries.push(...entries);
        observed.notFollowed += skipped.length;
      }
      return { entries, skipped, truncated: answer.body.truncated === true };
    },
    async readBlob({ sha }) {
      const answer = await broker.call('GET', `/internal/scans/v1/${scanId}/blob/${String(sha)}`, lease);
      if (answer.status !== 200 || !isObject(answer.body)) throw failed('file', answer.status);
      if (typeof answer.body.text !== 'string') return {};
      if (observed) observed.released.add(String(sha));
      return { text: answer.body.text };
    }
  };
}

export type RunOutcome = 'idle' | 'published' | 'stopped' | 'failed' | 'refused';

/* One scan: claim, read through the broker, analyse, publish or end. */
export async function runOnce(deps: { readonly broker: Broker; readonly worker: string; readonly heartbeatMs?: number; readonly audit?: typeof auditRepository }): Promise<RunOutcome> {
  const { broker, worker } = deps;
  const claimed = await broker.call('POST', '/internal/scans/v1/claim', null, { worker, engine: DECLARED });
  if (claimed.status === 204) return 'idle';
  if (claimed.status === 409) return 'refused';
  if (claimed.status !== 200 || !isObject(claimed.body)) throw new Error(`The broker refused the claim (${claimed.status})`);
  const scanId = String(claimed.body.scanId);
  const lease = String(claimed.body.leaseToken);
  const commit = String(claimed.body.commit);
  const budget = isObject(claimed.body.budget) ? claimed.body.budget : {};
  const seconds = Number(budget.seconds) > 0 ? Number(budget.seconds) : 600;
  const stop = new AbortController();
  let stopped = false;
  const renew = setInterval(() => {
    broker.call('POST', `/internal/scans/v1/${scanId}/heartbeat`, lease).then(answer => {
      if (answer.status === 409) { stopped = true; stop.abort(); }
    }, () => {});
  }, deps.heartbeatMs || 20000);
  const notFollowed: Record<string, number> = {};
  const observed: Observed = { entries: [], released: new Set(), notFollowed: 0 };
  const limits = {
    ...LIMITS,
    maxFiles: Math.min(LIMITS.maxFiles, Number(budget.files) > 0 ? Number(budget.files) : LIMITS.maxFiles),
    maxTotalBytes: Math.min(LIMITS.maxTotalBytes, Number(budget.bytes) > 0 ? Number(budget.bytes) : LIMITS.maxTotalBytes)
  };
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(seconds * 1000)]);
  const end = (reason: string) => broker.call('POST', `/internal/scans/v1/${scanId}/end`, lease, { reason }).catch(() => null);
  try {
    const audit = await (deps.audit || auditRepository)({ reader: brokerReader(broker, scanId, lease, commit, notFollowed, observed), scope: scanId, ref: commit, token: null, limits, signal });
    if (stopped) return 'stopped';
    const coverage = { ...coverageOf(audit, notFollowed), ...classesOf(observed) };
    const bounded = boundPublication(findingRows(Array.isArray(audit.findings) ? audit.findings : []), coverage);
    const published = await broker.call('POST', `/internal/scans/v1/${scanId}/publish`, lease, { engine: DECLARED, ...bounded });
    if (published.status === 200) return 'published';
    if (published.status === 409) return 'stopped';
    await end('worker_failed');
    return 'failed';
  } catch (error) {
    const code = isObject(error) ? error.code : undefined;
    if (stopped || code === 'SCAN_STOPPED') return 'stopped';
    await end(signal.aborted ? 'budget_exceeded' : code === 'SOURCE_UNAVAILABLE' ? 'source_unavailable' : 'engine_error');
    return 'failed';
  } finally {
    clearInterval(renew);
  }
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
  console.log(JSON.stringify({ event: 'scan-worker-started', worker, engine: ENGINE.version, ruleset: ENGINE.ruleset }));
  while (running) {
    let outcome: RunOutcome;
    try { outcome = await runOnce({ broker, worker }); } catch { outcome = 'idle'; }
    // A broker that will not run this engine or ruleset will not change its mind: stop, and say so.
    if (outcome === 'refused') throw new Error('The broker refused this engine or ruleset');
    if (outcome !== 'idle') console.log(JSON.stringify({ event: 'scan-worker-finished', outcome }));
    if (outcome === 'idle' && running) await new Promise(resolve => setTimeout(resolve, 2000));
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch(error => { console.error(JSON.stringify({ event: 'scan-worker-refused', reason: String(error && error.message) })); process.exitCode = 1; });
}
