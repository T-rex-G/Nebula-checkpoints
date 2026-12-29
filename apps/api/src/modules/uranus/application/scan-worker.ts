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
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { setFlagsFromString } from 'node:v8';
import { Worker } from 'node:worker_threads';
import { auditRepository, type AuditProgress, type AuditReader } from './audit-repository.ts';
import { BUDGET, analyseOffThread, scanOffThread, type OffThreadOptions, type WorkerBudget } from './audit-worker.ts';
import type { AuditTransport } from '../client/advisory-lookup.ts';
import { createIntelCache } from '../client/exploit-intel.ts';
import { lookupTransport, type AnswerTally, type SourceTallies } from './scan-lookups.ts';
import { isAnalysis, isScan, posted } from './worker-answers.ts';
import { SLOW_SKIP, triedFirst } from './manifest-trial.ts';
import { componentInventory, lockUnread, lockWatch } from './scan-inventory.ts';
import { LIMITS, type AuditLimits } from '../domain/audit-files.ts';
import { selectFiles } from './audit-engine.ts';
import { ENGINE } from '../domain/audit-catalog.ts';
import { POLICY_PATH, slaOf, type Sla } from '../../kepler/domain.ts';
import { SEVERITIES, findingRows, foundBy, isObject, type FindingRow } from './scan-findings.ts';
import { exposureOf, exposurePass, keyFileShare, type SecretCoverage, type Share } from './scan-exposure.ts';

/* A finding's row, evidence and advisory claims are scan-findings.ts's; they are named here too, as the worker's own. */
export {
  EVIDENCE_TEXT_BUDGET, EVIDENCE_VERSION, MAX_ADVISORIES, TRACE_STEPS, advisoryClaims, evidenceOf, findingRows, jsonbBytes,
  type AdvisoryClaim, type FindingEvidence, type FindingRow, type TraceStep
} from './scan-findings.ts';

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
/* The plane refuses a publication of more findings than this (scans.rs MAX_FINDINGS). */
export const MAX_PUBLISHED_FINDINGS = 5000;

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
  /*
   * Whether every manifest and lockfile of the tree is in the inventory. A file past the engine's traced set is read for
   * the rules alone, so a complete scan may have left a lockfile out (ADR-125). Absent where the engine did not say.
   */
  readonly inventoryComplete?: boolean;
  /* The eligibility policy the classes are counted under, and the counts (below). */
  readonly policy?: { readonly name: string; readonly ruleset: string };
  readonly classes?: Readonly<Record<string, { readonly inTree: number; readonly released: number }>>;
  readonly ineligible?: Readonly<Record<string, number>>;
  /* How far the trace went: the files it followed, by language, and the files it cut, truncated or failed on. */
  readonly analysis?: AnalysisCounts;
  /* The SLA clock the run applied, and whose (repositorySla, below); absent when that is not known. */
  readonly sla?: Sla & { readonly source: SlaSource };
  /* What the credential pass searched, and under which scheme; absent where the claim lent no key (scan-exposure.ts). */
  readonly secrets?: SecretCoverage;
  /* What the repository waives is among the findings (foundBy). Absent in a result from before it was: the plane holds that for one of other rules. */
  readonly waived?: 'listed';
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
    traced: {
      javascript: countOf(traced.javascript), python: countOf(traced.python), go: countOf(traced.go),
      java: countOf(traced.java), php: countOf(traced.php)
    },
    cut: countOf(traced.cut), truncated: countOf(traced.truncated), failed: countOf(traced.failed)
  };
  return { counts, limit: typeof traced.limit === 'string' && Object.hasOwn(ANALYSIS_LIMITS, traced.limit) ? ANALYSIS_LIMITS[traced.limit] ?? null : null };
}

/* The limit of a source that was asked and answered nothing, or not everything, or was not asked of all there was: what it would have said is not known. */
const unanswered = (source: 'licences' | 'registry', tally: AnswerTally | undefined, left: number): readonly string[] =>
  (tally && (tally.missed || (tally.answered && left)) ? [`dependency_${source}_${tally.answered ? 'incomplete' : 'not_checked'}`] : []);

export function coverageOf(audit: unknown, notFollowed: Readonly<Record<string, number>>, sources: Partial<SourceTallies> = {}, paths: readonly string[] = [], lostLocks?: ReadonlySet<string>): ScanCoverage {
  const { advisories } = sources;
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
  /*
   * Advisories count as checked only where the plane answered an OSV query (ADR-114 §4). The check is partial when some
   * question went unanswered, or when the engine itself says versions were never asked, were left unknown, or came from
   * an inventory it could not read whole; and when a lockfile of the tree gave it nothing, which it does not say.
   */
  const engine = isObject(coverage.advisories) ? coverage.advisories : null;
  const inventoryGap = !!engine && (engine.inventoryComplete === false || lockUnread(paths, lostLocks));
  const engineGap = !!engine && (inventoryGap || countOf(engine.unknown) > 0 || countOf(engine.notChecked) > 0);
  /* No package declared and no version to ask about, from an inventory read whole: nothing was left unchecked. */
  const packages = isObject(coverage.packages) ? coverage.packages : null;
  const nothingToAsk = !!engine && !!packages && !inventoryGap && countOf(engine.versions) === 0 && countOf(packages.declared) === 0;
  if (!nothingToAsk && !advisories?.answered) limits.push('dependency_advisories_not_checked');
  else if (!nothingToAsk && (advisories?.missed || engineGap)) limits.push('dependency_advisories_incomplete');
  /* What the engine left past its own bound on questions is not known either. */
  const licences = isObject(audit) && isObject(audit.licences) && isObject(audit.licences.status) ? audit.licences.status : {};
  limits.push(...unanswered('licences', sources.licences, countOf(licences.notAsked)), ...unanswered('registry', sources.registry, countOf(packages?.notChecked)));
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
    ...(engine && { inventoryComplete: engine.inventoryComplete === true && !inventoryGap }),
    ...(trace && { analysis: trace.counts })
  };
}

/*
 * The SLA clock the run applied, and whose, as Kepler reads it: the days by severity the repository's audit policy file
 * (POLICY_PATH) set, a value the file got wrong read as the default ('repository'); the defaults, for a file that could
 * not be read ('invalid') or a whole tree that holds none ('default'). Nothing for a tree cut short or a file the run did
 * not read: whose days apply is then not known.
 */
const SLA_SOURCES = Object.freeze(['repository', 'invalid', 'default'] as const);
type SlaSource = (typeof SLA_SOURCES)[number];
export function repositorySla(audit: unknown, observed: Observed, treeTruncated: boolean): Pick<ScanCoverage, 'sla'> {
  const policy = isObject(audit) && isObject(audit.policy) ? audit.policy : null;
  const source = SLA_SOURCES.find(one => one === policy?.source);
  const sla = slaOf(policy);
  const known = source !== 'default' || (!treeTruncated && !observed.entries.some(entry => entry.path === POLICY_PATH));
  return sla && source && known ? { sla: { ...sla, source } } : {};
}

/* The engine this worker runs, as it declares it at claim and at publication: the broker refuses any other. */
const DECLARED = Object.freeze({ name: ENGINE.name, version: ENGINE.version, ruleset: ENGINE.ruleset });

/* The most severe first and, of one severity, what is known before what is only a lead. */
const bySeverity = (a: FindingRow, b: FindingRow): number => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
  || Number(a.verdict === 'needs-validation') - Number(b.verdict === 'needs-validation');
/*
 * The publication under the bound: the least severe findings are held back first, and the coverage says so. Each row
 * is measured once, with the comma that joins it, against what the envelope leaves: one pass, so a large publication
 * never holds the thread (and the lease's heartbeat) for a stringify per row held back.
 */
export function boundPublication(findings: readonly FindingRow[], coverage: ScanCoverage, limit = PUBLICATION_LIMIT_BYTES): { findings: FindingRow[]; coverage: ScanCoverage } {
  const sorted = [...findings].sort(bySeverity);
  let total = Buffer.byteLength(JSON.stringify({ engine: DECLARED, findings: [], coverage }));
  const kept: FindingRow[] = [];
  for (const row of sorted) {
    total += Buffer.byteLength(JSON.stringify(row)) + (kept.length ? 1 : 0);
    if (total > limit || kept.length === MAX_PUBLISHED_FINDINGS) break;
    kept.push(row);
  }
  const held = kept.length < sorted.length;
  return { findings: kept, coverage: held ? { ...coverage, complete: false, limits: [...coverage.limits, 'findings_truncated'] } : coverage };
}

/* The paths of the tree whose text the broker released to this run (`released` holds their blob ids). */
export const releasedPaths = (observed: Observed): Set<string> =>
  new Set(observed.entries.filter(entry => observed.released.has(String(entry.sha))).map(entry => entry.path));

/*
 * A 409 from the broker, read: the lease ran out before this step (lapsed), or
 * the scan was cancelled, fenced or ran out of time (stopped). The plane says
 * which in the body's code.
 */
const LAPSED_CODE = 'SCAN_LEASE_LAPSED';
const STOPPED_CODE = 'SCAN_STOPPED';
/* The plane's own 503 (its store) or 408 (its request clock), or no answer at all: nothing is said of the source. */
const UNAVAILABLE_CODE = 'BROKER_UNAVAILABLE';
const PLANE_UNAVAILABLE = 503;
const PLANE_BUSY: ReadonlySet<number> = new Set([408, PLANE_UNAVAILABLE]);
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

/*
 * A released text as the scan reads it: as it was committed, but for one word on a line made to be slow to read. The pinned
 * engine's expression for a waiver takes time that grows with the cube of the spaces after a directive (400 spaces, 8
 * seconds) when the line is no waiver in the end, and it starts again at each directive, so one committed line could hold
 * this worker to the deadline. Whether a directive waives is decided here in one pass. On such a line one that does not is
 * unwritten, with a word of its own length: the engine finds no waiver, as it would have, and at once. No character moves,
 * and a waiver, however it is spaced, is left as it is. Two things follow, on such lines only. In a file whose comments the
 * engine reads as words (YAML, SQL, a Dockerfile), a finding on the line gets another id. And a line ends at a line feed
 * here, as for the engine: in a file with bare carriage returns the credential pass may list what such a line meant to waive.
 */
const WAIVER = 'nv-audit-ignore';
const UNWRITTEN = 'nv-audit-passed';
/* What a line has after its first directive when it may be slow: 16 spaces in a row, or more than 512 characters. "a  b" has neither. https://regex101.com/?flavor=javascript&regex=%5Cs%7B16%7D&testString=a%20%20b */
const LONG_SPACE = /\s{16}/;
const LONG_TAIL = 512;
/* What the engine reads after a directive (domain/audit-text.ts): the rules, " SEC-005, SEC-009"; then, if a mark follows, a reason; then the comment's end. https://regex101.com/?flavor=javascript&regex=%5Cs%2B%5BA-Z%5D%7B3%7D-%5Cd%7B3%7D%28%3F%3A%5Cs*%2C%5Cs*%5BA-Z%5D%7B3%7D-%5Cd%7B3%7D%29*&testString=%20SEC-005%2C%20SEC-009 */
const WAIVED_RULES = /\s+[A-Z]{3}-\d{3}(?:\s*,\s*[A-Z]{3}-\d{3})*/y;
const REASON_MARKS: readonly string[] = ['--', ':', '\u2014'];
const COMMENT_ENDS: readonly string[] = ['', '*/', '-->'];
const MAX_REASON = 200;
/* A reason has room for 13 more directives: one with more after it on its line does not reach the line's end. */
const LAST_DIRECTIVES = 14;

function waives(after: string): boolean {
  WAIVED_RULES.lastIndex = 0;
  const rules = WAIVED_RULES.exec(after);
  if (!rules) return false;
  const rest = after.slice(rules[0].length);
  return COMMENT_ENDS.some(end => {
    const trimmed = rest.trimEnd();
    if (!trimmed.endsWith(end)) return false;
    const said = (end ? trimmed.slice(0, -end.length) : rest).trimStart();
    if (!said) return true;
    const mark = REASON_MARKS.find(each => said.startsWith(each));
    if (!mark) return false;
    const given = said.slice(mark.length);
    const reason = given.trim();
    /* Spaces alone after a mark are a reason of one space to the engine. */
    return reason ? reason.length <= MAX_REASON && !reason.includes('*') : given.length > 0;
  });
}

function readLine(line: string): string {
  const at = line.indexOf(WAIVER);
  if (at < 0 || (line.length - at <= LONG_TAIL && !LONG_SPACE.test(line.slice(at)))) return line;
  const parts = line.split(WAIVER);
  /* The engine takes the first directive that waives, with all that follows it. */
  const from = Math.max(1, parts.length - LAST_DIRECTIVES);
  const found = parts.findIndex((_, index) => index >= from && waives(parts.slice(index).join(WAIVER)));
  const first = found < 0 ? parts.length : found;
  return [parts.slice(0, first).join(UNWRITTEN), ...parts.slice(first)].join(WAIVER);
}
const readText = (text: string): string => (text.includes(WAIVER) ? text.split('\n').map(readLine).join('\n') : text);

/* The reader Uranus reads through: the broker, and nothing else. */
export function brokerReader(broker: Broker, scanId: string, lease: string, commit: string, notFollowed: Record<string, number>, observed?: Observed, window?: ReadWindow): AuditReader {
  /* Each path's blob, as the tree listed it: a batch names blobs, never paths. */
  const shaOf = new Map<string, string>();
  const failed = (what: string, answer: BrokerAnswer): Error => {
    const halted = answer.status === 409 ? haltOf(answer) : null;
    const code = halted === 'lapsed' ? LAPSED_CODE : halted ? STOPPED_CODE : PLANE_BUSY.has(answer.status) ? UNAVAILABLE_CODE : 'SOURCE_UNAVAILABLE';
    return Object.assign(new Error(`The broker refused the ${what} (${answer.status})`), { code });
  };
  const ask: Broker['call'] = (...args) => broker.call(...args).catch(() => ({ status: PLANE_UNAVAILABLE, body: null }));
  return {
    async resolveCommit() { return { ref: commit, commitSha: commit }; },
    async readTree() {
      const answer = await ask('GET', `/internal/scans/v1/${scanId}/tree`, lease);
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
      const answer = await ask('GET', `/internal/scans/v1/${scanId}/blob/${String(sha)}`, lease);
      if (answer.status !== 200 || !isObject(answer.body)) throw failed('file', answer);
      if (typeof answer.body.text !== 'string') return {};
      if (observed) observed.released.add(String(sha));
      return { text: readText(answer.body.text) };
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
      const answer = await ask('POST', `/internal/scans/v1/${scanId}/blobs`, lease, { shas });
      if (answer.status === BATCH_TOO_LARGE) return Object.assign(texts, { failed: true });
      if (answer.status !== 200 || !isObject(answer.body) || !Array.isArray(answer.body.blobs)) throw failed('files', answer);
      const given = new Map(answer.body.blobs.filter(isObject).flatMap(blob => (typeof blob.sha === 'string' && typeof blob.text === 'string' ? [[blob.sha, blob.text] as const] : [])));
      for (const filePath of paths) {
        const sha = shaOf.get(filePath);
        const text = sha === undefined ? undefined : given.get(sha);
        if (sha === undefined || text === undefined) continue;
        texts.set(filePath, { text: readText(text) });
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
const budgetLeft = (claim: Readonly<Record<string, unknown>>): Share => {
  const budget = isObject(claim.budget) ? claim.budget : {};
  const left = (remaining: unknown, whole: unknown, fallback: number): number => {
    if (typeof remaining === 'number' && Number.isSafeInteger(remaining) && remaining >= 0) return remaining;
    return Number(whole) > 0 ? Number(whole) : fallback;
  };
  return {
    files: left(claim.remainingFiles, budget.files, LIMITS.maxFiles + (LIMITS.maxOverflowFiles || 0)),
    bytes: left(claim.remainingBytes, budget.bytes, LIMITS.maxTotalBytes + (LIMITS.maxOverflowBytes || 0))
  };
};
export function readLimits(claim: Readonly<Record<string, unknown>>, kept: Share = { files: 0, bytes: 0 }): AuditLimits {
  const overflowFiles = LIMITS.maxOverflowFiles || 0;
  const overflowBytes = LIMITS.maxOverflowBytes || 0;
  const left = budgetLeft(claim);
  /* What the credential pass keeps for key files is not the engine's to read. */
  const files = left.files - kept.files;
  const bytes = left.bytes - kept.bytes;
  const maxFiles = Math.min(LIMITS.maxFiles, files);
  const maxTotalBytes = Math.min(LIMITS.maxTotalBytes, bytes);
  return { ...LIMITS, maxFiles, maxTotalBytes, maxOverflowFiles: Math.min(overflowFiles, files - maxFiles), maxOverflowBytes: Math.min(overflowBytes, bytes - maxTotalBytes) };
}

/*
 * The time an attempt keeps back from reading past the traced set: what the last batch of the rules, the analysis and its
 * rules-only run may each take on the analysis thread, and the publication.
 */
const PUBLISH_MS = 30_000;
/* What the analysis (with the interactive audit's trace time), its rules-only run and the publication keep back: the dependency lookups end before it. */
const analysisReserveMs = (budget: WorkerBudget = BUDGET): number => budget.hardMs + budget.fallbackMs + PUBLISH_MS;
export const readingReserveMs = (budget: WorkerBudget = BUDGET): number => budget.rulesMs + analysisReserveMs(budget);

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
/*
 * The analysis thread's heap follows the host: a quarter of its memory, never less than the interactive audit's cap, which
 * is sized for a 512 MB instance, and never more than twice it. Under that cap d7191f85 stood at the trace's ceiling: one
 * run was complete and the next was stopped for memory in its last pass, at 1 GiB and at 4 GiB alike. A host whose memory
 * is not known keeps the base's. The thread is made with this heap (sizeAnalysisThreads) and watched at it (scanBudget).
 */
const HEAP_SHARE_OF_HOST = 4;
const HEAP_AT_MOST = 2;
export function analysisHeapMb(memoryBytes: number | null, base: WorkerBudget = BUDGET): number {
  const share = memoryBytes === null ? 0 : Math.floor(memoryBytes / (1024 * 1024) / HEAP_SHARE_OF_HOST);
  return Math.min(base.heapMb * HEAP_AT_MOST, Math.max(base.heapMb, share));
}
export function scanBudget(leftMs: number, base: WorkerBudget = BUDGET, memoryBytes: number | null = null): WorkerBudget {
  const afterTrace = base.hardMs - base.traceMs;
  const traceMs = Math.max(0, Math.floor(leftMs) - afterTrace - base.fallbackMs - PUBLISH_MS);
  return Object.freeze({ ...base, heapMb: analysisHeapMb(memoryBytes, base), traceMs, hardMs: traceMs + afterTrace, traceHeapShare: Math.min(base.traceHeapShare, traceHeapShareFor(memoryBytes)) });
}
/* The host's memory, from the variable the host sets, or null. */
export function memoryOf(env: NodeJS.ProcessEnv): number | null {
  const value = Number(env.NV_SCAN_MEMORY_BYTES);
  return Number.isSafeInteger(value) && value > 0 ? value : null;
}

/*
 * Files the engine was not given for a reason of this worker's are skipped for it, not unreadable: those the time cut off,
 * which the broker was never asked for, and the manifests held back (manifest-trial.ts).
 */
export const TIME_SKIP = 'time_budget';
export function notGiven(audit: unknown, reasons: Readonly<Record<string, number>>): unknown {
  const given = Object.fromEntries(Object.entries(reasons).filter(([, count]) => count > 0));
  const all = Object.values(given).reduce((sum, count) => sum + count, 0);
  if (!all || !isObject(audit) || !isObject(audit.coverage)) return audit;
  const { coverage } = audit;
  const skipped = isObject(coverage.skipped) ? coverage.skipped : {};
  return { ...audit, coverage: { ...coverage, unreadable: Math.max(0, Number(coverage.unreadable) - all), skipped: { ...skipped, ...given } } };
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
  /* The credential pass, under the key the claim lends; without one, what the engine finds is published as it is (ADR-120). */
  const lent = exposureOf(claimed.body);
  const share = keyFileShare(budgetLeft(claimed.body));
  const limits = readLimits(claimed.body, lent ? share : undefined);
  const pass = lent && exposurePass({ lent, share, limits, late: () => now() >= window.until });
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(seconds * MS_PER_SECOND)]);
  const end = (reason: string) => broker.call('POST', `/internal/scans/v1/${scanId}/end`, lease, { reason }).catch(() => null);
  const finished = (outcome: RunOutcome, code: string | null): RunOutcome => { state.over = true; say('scan-worker-finished', outcome, code); return outcome; };
  const heard = (stage: string, detail?: Readonly<Record<string, unknown>>): void => { state.progress = progressOf(stage, detail) || state.progress; };
  const thread = { ...deps.thread, signal };
  try {
    /* Dependency questions go to the plane, which asks only what the owner consented to (ADR-114 §3), until the analysis' time. */
    const lookupsUntil = ends - analysisReserveMs(deps.thread?.budget);
    const { transport: lookups, sources } = lookupTransport(broker, scanId, lease, () => now() >= lookupsUntil);
    const tried = triedFirst(brokerReader(broker, scanId, lease, commit, notFollowed, observed, window), thread);
    const { reader, lost } = lockWatch(tried.reader);
    const audit = await (deps.audit || auditRepository)({
      reader: pass ? pass.watch(reader) : reader, scope: scanId, ref: commit, token: null, limits, signal,
      queryTransport: BROKER_QUERIES,
      advisoryTransport: lookups, licenceTransport: lookups, intelTransport: lookups, registryTransport: lookups,
      /* This scan's own: an answer another scan was given, under another owner's consent, is not this one's. */
      intelCache: createIntelCache(),
      /* Off the event loop, as the interactive audit runs it: the renewals above keep their time while the engine works. */
      analyser: async input => posted(await analyseOffThread(input, { ...thread, budget: scanBudget(ends - now(), deps.thread?.budget, deps.memoryBytes ?? null), onStage: stage => heard(stage) }), isAnalysis),
      scanner: async input => posted(await scanOffThread(input, thread), isScan),
      onProgress: (update: AuditProgress) => heard(update.stage, update)
    });
    if (state.halted) return finished(state.halted, state.code);
    const counted = coverageOf(notGiven(audit, { [TIME_SKIP]: window.deferred, [SLOW_SKIP]: tried.held.count }), notFollowed, sources, observed.entries.map(entry => entry.path), lost);
    const covered: ScanCoverage = { ...counted, ...classesOf(observed), ...repositorySla(audit, observed, counted.treeTruncated), waived: 'listed' };
    const findings = foundBy(audit);
    const bounded = boundPublication(findingRows(pass ? pass.merge(findings) : findings), pass ? pass.account(covered) : covered);
    heard('publishing');
    /* The inventory first, under the same lease: a refusal of it is logged, and the findings are published all the same. */
    const inventoried = await broker.call('POST', `/internal/scans/v1/${scanId}/components`, lease, componentInventory(audit, releasedPaths(observed), PUBLICATION_LIMIT_BYTES));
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
    /* Ended by no one: the lease lapses, and the plane gives the scan another attempt while it has one. */
    if (code === UNAVAILABLE_CODE && !signal.aborted) return finished('lapsed', UNAVAILABLE_CODE);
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
 * watches: both come from the host's memory, so the watch and the trace's
 * ceiling are never above what the thread was made with. This thread's own
 * heap keeps the bound it started with.
 */
export function sizeAnalysisThreads(memoryBytes: number | null): void {
  setFlagsFromString(`--max-old-space-size=${analysisHeapMb(memoryBytes)}`);
}

/*
 * The worker's own thread, watched. It reads the manifests, renews the lease, keeps the scan's time and hears a stop: a
 * manifest made to be slow to read holds all of that, and every workspace's scans, for hours. A thread beside it hears from
 * it, and counts how often it does not. After STALLED_MS of silence, past the plane's lease of a minute and so past any use
 * of the attempt, it says so and ends the process: the host starts another (scripts/genesis-host.js, sustain), and the
 * plane gives a scan up after three. It counts rather than times, so a machine that was paused is one silence, not many.
 */
export const STALLED_MS = 90_000;
const LOOKS = 18;
const WATCH = `
  const { parentPort, workerData: { ms, looks } } = require('node:worker_threads');
  let silent = 0;
  parentPort.on('message', () => { silent = 0; });
  setInterval(() => {
    silent += 1;
    if (silent <= looks) return;
    try { require('node:fs').writeSync(2, JSON.stringify({ event: 'scan-worker-stalled', ms }) + '\\n'); } catch {}
    process.kill(process.pid, 'SIGKILL');
  }, ms / looks);`;
export function watchMainThread(ms: number = STALLED_MS): void {
  const watcher = new Worker(WATCH, { eval: true, env: {}, workerData: { ms, looks: LOOKS } });
  watcher.unref();
  setInterval(() => { watcher.postMessage(null); }, ms / LOOKS).unref();
}

/* The process: one scan at a time, until it is told to stop. A test shortens how long it may be silent. */
export async function main(env: NodeJS.ProcessEnv = process.env, stalledMs: number = STALLED_MS): Promise<void> {
  const secretFile = env.NV_SCAN_WORKER_SECRET_FILE;
  if (!secretFile || !env.NV_SCAN_BROKER_URL) throw new Error('NV_SCAN_BROKER_URL and NV_SCAN_WORKER_SECRET_FILE are required');
  const broker = createBroker({ base: env.NV_SCAN_BROKER_URL, secret: readFileSync(secretFile, 'utf8').trim() });
  const worker = /^[A-Za-z0-9._:-]{1,64}$/.test(String(env.NV_SCAN_WORKER_NAME || '')) ? String(env.NV_SCAN_WORKER_NAME) : `worker-${process.pid}`;
  let running = true;
  const quit = (): void => { running = false; };
  process.once('SIGTERM', quit);
  process.once('SIGINT', quit);
  watchMainThread(stalledMs);
  const memoryBytes = memoryOf(env);
  sizeAnalysisThreads(memoryBytes);
  console.log(JSON.stringify({ event: 'scan-worker-started', worker, engine: ENGINE.version, ruleset: ENGINE.ruleset }));
  while (running) {
    let outcome: RunOutcome;
    try { outcome = await runOnce({ broker, worker, memoryBytes }); } catch { outcome = 'idle'; }
    // A broker that will not run this engine or ruleset will not change its mind: stop, and say so.
    if (outcome === 'refused') throw new Error('The broker refused this engine or ruleset');
    if (outcome === 'idle' && running) await new Promise(resolve => setTimeout(resolve, 2000));
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch(error => { console.error(JSON.stringify({ event: 'scan-worker-refused', reason: String(error && error.message) })); process.exitCode = 1; });
}
