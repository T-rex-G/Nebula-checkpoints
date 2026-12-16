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
import { LIMITS } from '../domain/audit-files.ts';
import { ENGINE } from '../domain/audit-catalog.ts';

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
}

const clip = (value: unknown, max: number): string => String(value ?? '').slice(0, max);

export function findingRows(findings: readonly unknown[]): FindingRow[] {
  const rows: FindingRow[] = [];
  for (const finding of findings) {
    if (!isObject(finding)) continue;
    const severity = String(finding.severity);
    if (!SEVERITIES.includes(severity)) continue;
    const raw = String(finding.id ?? '');
    const findingId = /^[A-Za-z0-9_-]{1,128}$/.test(raw) ? raw : createHash('sha256').update(raw).digest('hex');
    const line = Number.isSafeInteger(finding.line) && Number(finding.line) >= 1 ? Number(finding.line) : null;
    const path = typeof finding.path === 'string' && finding.path ? finding.path.slice(0, 4096) : null;
    rows.push({
      findingId, ruleId: clip(finding.rule, 128) || 'unknown', category: clip(finding.category, 64) || 'unknown', severity,
      verdict: clip(finding.verdict, 64) || 'unknown', title: clip(finding.title, 300) || clip(finding.rule, 300) || 'Finding',
      why: clip(finding.why, 4000), fix: clip(finding.fix, 4000), path, line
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
export function brokerReader(broker: Broker, scanId: string, lease: string, commit: string, notFollowed: Record<string, number>): AuditReader {
  const failed = (what: string, status: number): Error => Object.assign(new Error(`The broker refused the ${what} (${status})`), { code: status === 409 ? 'SCAN_STOPPED' : 'SOURCE_UNAVAILABLE' });
  return {
    async resolveCommit() { return { ref: commit, commitSha: commit }; },
    async readTree() {
      const answer = await broker.call('GET', `/internal/scans/v1/${scanId}/tree`, lease);
      if (answer.status !== 200 || !isObject(answer.body)) throw failed('tree', answer.status);
      const entries = Array.isArray(answer.body.entries) ? answer.body.entries.filter(isObject).map(entry => ({ path: String(entry.path), sha: entry.sha, size: entry.size })) : [];
      const skipped = Array.isArray(answer.body.skipped) ? answer.body.skipped.filter(isObject).map(entry => ({ path: String(entry.path), reason: String(entry.reason) })) : [];
      for (const entry of skipped) notFollowed[entry.reason] = (notFollowed[entry.reason] || 0) + 1;
      return { entries, skipped, truncated: answer.body.truncated === true };
    },
    async readBlob({ sha }) {
      const answer = await broker.call('GET', `/internal/scans/v1/${scanId}/blob/${String(sha)}`, lease);
      if (answer.status !== 200 || !isObject(answer.body)) throw failed('file', answer.status);
      return typeof answer.body.text === 'string' ? { text: answer.body.text } : {};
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
  const limits = {
    ...LIMITS,
    maxFiles: Math.min(LIMITS.maxFiles, Number(budget.files) > 0 ? Number(budget.files) : LIMITS.maxFiles),
    maxTotalBytes: Math.min(LIMITS.maxTotalBytes, Number(budget.bytes) > 0 ? Number(budget.bytes) : LIMITS.maxTotalBytes)
  };
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(seconds * 1000)]);
  const end = (reason: string) => broker.call('POST', `/internal/scans/v1/${scanId}/end`, lease, { reason }).catch(() => null);
  try {
    const audit = await (deps.audit || auditRepository)({ reader: brokerReader(broker, scanId, lease, commit, notFollowed), scope: scanId, ref: commit, token: null, limits, signal });
    if (stopped) return 'stopped';
    const coverage = coverageOf(audit, notFollowed);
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
