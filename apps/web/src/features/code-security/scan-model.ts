/*
 * Code Security's scans as the workspace shows them: the scan service's
 * answers read as it writes them, a scan's findings grouped by Uranus's
 * severities, what was and was not read said from the coverage's own numbers,
 * and when the page asks again about a scan that is still going. No DOM here.
 *
 * A result is never read as cleaner than its coverage allows. Coverage that
 * says it is complete while its own numbers say otherwise is incomplete, and
 * a scan with no findings over incomplete coverage says that it is not a
 * clean result. A finding's words are the rule's own and are only ever text.
 */
import { isSha256Hex } from '../../../../../packages/contracts/src/ids.ts';
import type { Look } from '../assets/assets-model.ts';

export const SCANS_PATH = '/api/code-security/v1/scans';

export const SCAN_STATES = Object.freeze(['queued', 'running', 'succeeded', 'failed', 'cancelled', 'fenced'] as const);
export type ScanState = (typeof SCAN_STATES)[number];
/* Where a scan is, as the store records it with each step (migration 043): admitted, claimed by a worker, its tree listed, files read, then the worker's own analysis, and the end. */
export const SCAN_STAGES = Object.freeze(['queued', 'claimed', 'listing', 'reading', 'analysing', 'scanning', 'publishing', 'finished'] as const);
export type ScanStage = (typeof SCAN_STAGES)[number];
/* Why a scan was made (056): a person asked, or its owner has the repository scanned on its own and this brought it. */
export const SCAN_TRIGGERS = Object.freeze(['person', 'push', 'schedule', 'catch_up'] as const);
export type ScanTrigger = (typeof SCAN_TRIGGERS)[number];
/* Uranus 3.0.0's severities, most severe first (apps/api/src/modules/uranus/domain/audit-catalog.ts). */
export const SEVERITIES = Object.freeze(['critical', 'serious', 'warning'] as const);
export type Severity = (typeof SEVERITIES)[number];

/* How many of how many the worker says it has done in its stage: counts, never a percentage. */
export interface ScanProgress {
  readonly done: number;
  readonly total: number;
}

/*
 * What the service last saw of its scanners: whether it takes any, when one last asked it for a scan (null: none since
 * it started), and whether every one of its places for running scans was then taken.
 */
export interface Queue {
  readonly workers: boolean;
  readonly workerAskedAt: string | null;
  readonly full: boolean;
  readonly atOnce: number;
}

export interface Scan {
  readonly scanId: string;
  readonly assetId: string;
  readonly fullName: string;
  /* The commit the scan reads; null until the scan has fixed one. */
  readonly commit: string | null;
  readonly state: ScanState;
  readonly reason: string | null;
  /* Null from a service that does not say. */
  readonly trigger: ScanTrigger | null;
  readonly requestedAt: string;
  /* When a worker first took it; null while it has only queued, or if it never started. */
  readonly startedAt: string | null;
  /* When the broker recorded the commit's tree. */
  readonly listedAt: string | null;
  readonly finishedAt: string | null;
  readonly findingCount: number | null;
  /* Attempts made of the most it may have; null from a service that does not say. */
  readonly attempts: number | null;
  readonly maxAttempts: number | null;
  readonly stage: ScanStage | null;
  readonly stageAt: string | null;
  readonly progress: ScanProgress | null;
  readonly lastProgressAt: string | null;
  /* The stage the latest attempt that did not succeed had reached. */
  readonly failedStage: ScanStage | null;
  /* For a running scan whose last attempt stopped answering: when it may be tried again. */
  readonly retryAt: string | null;
  /* For a running scan whose latest attempt stopped answering: when its lease ran out. Null while an attempt holds it. */
  readonly lapsedAt: string | null;
  /* For a queued scan: how many of its workspace's queued scans a worker takes before it. Absent once it has left the queue, or from a service that does not say. */
  readonly queuedAhead?: number;
  /* For a queued scan: what the service last saw of its scanners. Absent once it has left the queue, or from a service that does not say. */
  readonly queue?: Queue;
  /* The service's clock when it answered, which times are measured against. */
  readonly observedAt: string | null;
}

export interface Finding {
  readonly findingId: string;
  readonly ruleId: string;
  readonly category: string;
  readonly severity: Severity;
  readonly verdict: string;
  readonly title: string;
  readonly why: string;
  readonly fix: string;
  readonly path: string | null;
  readonly line: number | null;
}

export interface Coverage {
  readonly filesInTree: number;
  readonly eligible: number;
  readonly read: number;
  readonly unreadable: number;
  readonly skipped: Readonly<Record<string, number>>;
  readonly treeTruncated: boolean;
  readonly complete: boolean;
  readonly limits: readonly string[];
  /* Coverage by class (NX-6): null for a scan published before it was counted. */
  readonly classes: readonly CoverageClass[] | null;
  readonly ineligible: Readonly<Record<string, number>> | null;
  /* What looks like a credential and is not listed as a finding (ADR-120): null for a scan that was lent no key to name them. */
  readonly secrets: { readonly waived: number; readonly inTestPaths: number } | null;
  /* Whether the findings that the repository itself waives are listed with the others: a scan of before left them out. */
  readonly waived: boolean;
}

/* One class of the engine's selection, as the scanner counts it: how many of its files the tree holds, and how many it was given. The store holds the totals, not each class, to the broker's record. */
export interface CoverageClass {
  readonly name: string;
  readonly inTree: number;
  readonly released: number;
}

/*
 * What the control plane's broker itself recorded of a scan's source, and the ruleset the worker declared: its numbers,
 * not the worker's. Reserved is what the budget was charged for; released is text the broker let the worker have, after
 * checking the bytes were the blob asked for and that the scan still had its authority. It cannot say what the worker
 * analysed, only what it was given.
 */
export interface BrokerRecord {
  readonly filesListed: number;
  readonly entriesNotFollowed: number;
  readonly filesReserved: number;
  readonly filesReleased: number;
  readonly filesWithheld: number;
  readonly filesNotText: number;
  readonly filesUnavailable: number;
  readonly filesUnanswered: number;
  readonly bytesReserved: number;
  readonly bytesReleased: number;
  readonly findingsWithoutReleasedText: number;
  readonly treeTruncated: boolean;
  readonly rulesetDigest: string;
}

const BROKER_COUNTS = Object.freeze([
  'filesListed', 'entriesNotFollowed', 'filesReserved', 'filesReleased', 'filesWithheld', 'filesNotText', 'filesUnavailable',
  'filesUnanswered', 'bytesReserved', 'bytesReleased', 'findingsWithoutReleasedText'
] as const);

export interface ScanDetail {
  readonly scan: Scan;
  readonly findings: readonly Finding[];
  /* Null when the service reported none: a scan that has not finished has read nothing to report on. */
  readonly coverage: Coverage | null;
  /* Null for a scan published before the broker kept its release record, or not yet published. */
  readonly broker: BrokerRecord | null;
}

export const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
export const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
export const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
export const oneOf =<T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);
const textOrNull = (value: unknown): value is string | null => value === null || isText(value);

/* A value the service may leave out, as null; undefined when it is there and not what the service writes, which refuses the scan. */
export function maybe<T>(value: unknown, valid: (one: unknown) => one is T): T | null | undefined {
  if (value === null || value === undefined) return null;
  return valid(value) ? value : undefined;
}
const isStage = (value: unknown): value is ScanStage => oneOf(SCAN_STAGES, value);
const isProgress = (value: unknown): value is ScanProgress =>
  isRecord(value) && isCount(value.done) && isCount(value.total) && value.done <= value.total;

function readScan(one: unknown): Scan | null {
  if (!isRecord(one)) return null;
  const { scanId, assetId, fullName, commit, state, reason, requestedAt, finishedAt, findingCount } = one;
  if (!isText(scanId) || !isText(assetId) || !isText(fullName) || !oneOf(SCAN_STATES, state) || !isText(requestedAt)) return null;
  const said = reason === undefined || reason === '' ? null : reason;
  const commitOrNull = commit === undefined || commit === '' ? null : commit;
  if (!textOrNull(commitOrNull) || !textOrNull(said) || !(finishedAt === null || finishedAt === undefined || isText(finishedAt))) return null;
  if (!(findingCount === null || findingCount === undefined || isCount(findingCount))) return null;
  const times = {
    startedAt: maybe(one.startedAt, isText), listedAt: maybe(one.listedAt, isText), stageAt: maybe(one.stageAt, isText),
    lastProgressAt: maybe(one.lastProgressAt, isText), retryAt: maybe(one.retryAt, isText), lapsedAt: maybe(one.lapsedAt, isText),
    observedAt: maybe(one.observedAt, isText)
  };
  const attempts = maybe(one.attempts, isCount);
  const maxAttempts = maybe(one.maxAttempts, isCount);
  const stage = maybe(one.stage, isStage);
  const failedStage = maybe(one.failedStage, isStage);
  const progress = maybe(one.progress, isProgress);
  const ahead = maybe(one.queuedAhead, isCount);
  const trigger = maybe(one.trigger, (value): value is ScanTrigger => oneOf(SCAN_TRIGGERS, value));
  const read = [...Object.values(times), attempts, maxAttempts, stage, failedStage, progress, ahead, trigger];
  if (read.some(value => value === undefined)) return null;
  return {
    scanId, assetId, fullName, commit: commitOrNull, state, reason: said, trigger: trigger ?? null, requestedAt, finishedAt: finishedAt ?? null, findingCount: findingCount ?? null,
    startedAt: times.startedAt ?? null, listedAt: times.listedAt ?? null, stageAt: times.stageAt ?? null, lastProgressAt: times.lastProgressAt ?? null,
    retryAt: times.retryAt ?? null, lapsedAt: times.lapsedAt ?? null, observedAt: times.observedAt ?? null, attempts: attempts ?? null, maxAttempts: maxAttempts ?? null,
    stage: stage ?? null, failedStage: failedStage ?? null, progress: progress ? { done: progress.done, total: progress.total } : null,
    ...(typeof ahead === 'number' ? { queuedAhead: ahead } : {})
  };
}

function readFinding(one: unknown): Finding | null {
  if (!isRecord(one)) return null;
  const { findingId, ruleId, category, severity, verdict, title, why, fix, path, line } = one;
  if (!isText(findingId) || !isText(ruleId) || typeof category !== 'string' || !oneOf(SEVERITIES, severity) || typeof verdict !== 'string') return null;
  if (!isText(title) || typeof why !== 'string' || typeof fix !== 'string') return null;
  if (!textOrNull(path) || !(line === null || (isCount(line) && line > 0))) return null;
  return { findingId, ruleId, category, severity, verdict, title, why, fix, path, line };
}

function readCoverage(one: unknown): Coverage | null {
  if (!isRecord(one)) return null;
  const { filesInTree, eligible, read, unreadable, skipped, treeTruncated, complete, limits } = one;
  if (!isCount(filesInTree) || !isCount(eligible) || !isCount(read) || !isCount(unreadable)) return null;
  if (!isRecord(skipped) || !Object.values(skipped).every(isCount)) return null;
  if (typeof treeTruncated !== 'boolean' || typeof complete !== 'boolean' || !Array.isArray(limits) || !limits.every(isText)) return null;
  const { classes, ineligible } = one;
  const counted = isRecord(classes)
    ? Object.entries(classes).flatMap(([name, counts]) => (isRecord(counts) && isCount(counts.inTree) && isCount(counts.released)
      ? [{ name, inTree: counts.inTree, released: counts.released }] : []))
    : null;
  if (classes !== undefined && (counted === null || counted.length !== Object.keys(classes as object).length)) return null;
  const reasons = isRecord(ineligible) && Object.values(ineligible).every(isCount) ? { ...ineligible } as Record<string, number> : null;
  const { secrets } = one;
  const setAside = isRecord(secrets) && isCount(secrets.waived) && isCount(secrets.inTestPaths) ? { waived: secrets.waived, inTestPaths: secrets.inTestPaths } : null;
  if (secrets !== undefined && !setAside) return null;
  return {
    filesInTree, eligible, read, unreadable, skipped: { ...skipped } as Record<string, number>, treeTruncated, complete, limits: [...limits] as string[],
    classes: counted, ineligible: reasons, secrets: setAside, waived: one.waived === 'listed'
  };
}

function readBroker(one: unknown): BrokerRecord | null {
  if (!isRecord(one) || !BROKER_COUNTS.every(key => isCount(one[key]))) return null;
  const { treeTruncated, rulesetDigest } = one;
  if (typeof treeTruncated !== 'boolean' || typeof rulesetDigest !== 'string' || !isSha256Hex(rulesetDigest)) return null;
  const counts = Object.fromEntries(BROKER_COUNTS.map(key => [key, one[key]])) as Record<(typeof BROKER_COUNTS)[number], number>;
  if (counts.filesReleased > counts.filesReserved || counts.bytesReleased > counts.bytesReserved) return null;
  return { ...counts, treeTruncated, rulesetDigest };
}

/* A repository's scans, newest first as the service lists them, or null when the answer is not a list of scans. */
/* The queue an answer names, kept with each scan of it that is still queued; an answer whose queue is malformed is refused, as any malformed part refuses it. */
export function readQueue(value: unknown): Queue | null | undefined {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || typeof value.workers !== 'boolean' || typeof value.full !== 'boolean' || !isCount(value.atOnce) || !textOrNull(value.workerAskedAt)) return undefined;
  return { workers: value.workers, workerAskedAt: value.workerAskedAt, full: value.full, atOnce: value.atOnce };
}
const waitingIn = (queue: Queue | null, scan: Scan): Scan => (queue && scan.state === 'queued' ? { ...scan, queue } : scan);

export function readScans(body: unknown): readonly Scan[] | null {
  if (!isRecord(body) || !Array.isArray(body.scans)) return null;
  const queue = readQueue(body.queue);
  const scans = body.scans.map(readScan);
  return queue !== undefined && scans.every((one): one is Scan => one !== null) ? scans.map(one => waitingIn(queue, one)) : null;
}

/* One scan with its findings and coverage, or null when any part is not what the service writes. */
export function readScanDetail(body: unknown): ScanDetail | null {
  if (!isRecord(body) || !Array.isArray(body.findings ?? [])) return null;
  const scan = readScan(body.scan);
  const findings = ((body.findings ?? []) as unknown[]).map(readFinding);
  const coverage = body.coverage === undefined || body.coverage === null ? null : readCoverage(body.coverage);
  const queue = readQueue(body.queue);
  if (!scan || queue === undefined || !findings.every((one): one is Finding => one !== null)) return null;
  if (coverage === null && body.coverage !== undefined && body.coverage !== null) return null;
  const kept = isRecord(body.coverage) ? body.coverage.broker : undefined;
  /* A scan published before the broker told reserved from released kept `filesServed`: it has no release record to show. */
  const before = isRecord(kept) && 'filesServed' in kept && !('filesReleased' in kept);
  const broker = kept === undefined || before ? null : readBroker(kept);
  if (kept !== undefined && !before && broker === null) return null;
  return { scan: waitingIn(queue, scan), findings, coverage, broker };
}

/* The scan a request started, or null. */
export function readStarted(body: unknown): { readonly scanId: string; readonly state: ScanState } | null {
  return isRecord(body) && isText(body.scanId) && oneOf(SCAN_STATES, body.state) ? { scanId: body.scanId, state: body.state } : null;
}

/*
 * The key a scan request carries, so asking again is the same scan: the key
 * still held for this repository, or a new one. It is held until an answer
 * settles the request -- any answer but none or the service's own failure.
 */
export type HeldRequest = { readonly assetId: string; readonly key: string };
export const requestKey = (held: HeldRequest | null, assetId: string, mint: () => string): HeldRequest =>
  held && held.assetId === assetId ? held : { assetId, key: mint() };
const SERVICE_FAILED_FROM = 500;
export const settles = (status: number | null): boolean => status !== null && status < SERVICE_FAILED_FROM;

export const scansPath = (assetId: string): string => `${SCANS_PATH}?assetId=${encodeURIComponent(assetId)}`;
export const scanPath = (scanId: string): string => `${SCANS_PATH}/${encodeURIComponent(scanId)}`;
export const cancelPath = (scanId: string): string => `${scanPath(scanId)}/cancel`;

/* ---- Asking again ------------------------------------------------------------- */

export const POLL_MS = 2_000;

export const isActive = (state: ScanState): boolean => state === 'queued' || state === 'running';

/*
 * How long until the page asks about a scan again, or null for not at all:
 * only a scan still queued or running, only while the page is visible, and
 * never while the last question is still out -- one request at a time.
 */
export function nextPoll(at: { readonly state: ScanState; readonly visible: boolean; readonly asking: boolean }): number | null {
  return isActive(at.state) && at.visible && !at.asking ? POLL_MS : null;
}

/* ---- Words ---------------------------------------------------------------------- */

const STATE_LABELS: Readonly<Record<ScanState, string>> = Object.freeze({
  queued: 'Queued', running: 'Running', succeeded: 'Finished', failed: 'Failed', cancelled: 'Cancelled', fenced: 'Stopped'
});

const STATE_SENTENCES: Readonly<Record<ScanState, string>> = Object.freeze({
  queued: 'Waiting to start.',
  running: 'Scanning the repository at this commit.',
  succeeded: 'The scan finished.',
  failed: 'The scan failed, so it has no result.',
  cancelled: 'The scan was cancelled, so it has no result.',
  fenced: 'The scan was stopped because access to the repository changed while it ran, so it has no result.'
});

export const stateLabel = (state: ScanState): string => STATE_LABELS[state];
export const stateSentence = (state: ScanState): string => STATE_SENTENCES[state];
/*
 * A running scan whose latest attempt stopped answering, as the service says it (lapsedAt, scans.rs VIEW): with retryAt
 * when it will be tried again ('waiting'); without one when no attempt is left or a cancel was asked, and it will end
 * with no result ('ending'). Null for any other scan, a later attempt running after an earlier one stopped included.
 */
type Lapsed = Pick<Scan, 'state' | 'retryAt' | 'lapsedAt'>;
export function lapseOf(scan: Lapsed): 'waiting' | 'ending' | null {
  if (scan.state !== 'running' || !scan.lapsedAt) return null;
  return scan.retryAt ? 'waiting' : 'ending';
}
const ENDING_SENTENCE = 'The scan stopped answering and will not be tried again, so it will end with no result.';
/* A scan's sentence, its times as `time` writes them: a lapsed running scan is waiting to try again from when it may, or ending; not scanning. */
export function scanSentence(scan: Lapsed, time: (at: string) => string): string {
  const lapse = lapseOf(scan);
  if (lapse === 'waiting' && scan.retryAt) return `Waiting to try again, from ${time(scan.retryAt)}.`;
  return lapse === 'ending' ? ENDING_SENTENCE : STATE_SENTENCES[scan.state];
}

/*
 * A scan's state as it is drawn beside its word. A finished scan is neutral,
 * not good: finishing says nothing about what it found or how much it read,
 * which its coverage says.
 */
const SCAN_LOOKS: Readonly<Record<ScanState, Look>> = Object.freeze({
  queued: { tone: 'pending', glyph: 'ring' },
  running: { tone: 'info', glyph: 'dot' },
  succeeded: { tone: 'neutral', glyph: 'check' },
  failed: { tone: 'critical', glyph: 'cross' },
  cancelled: { tone: 'neutral', glyph: 'dash' },
  fenced: { tone: 'serious', glyph: 'stop' }
});
export const scanLook = (state: ScanState): Look => SCAN_LOOKS[state];

/* ---- Where a scan stands ------------------------------------------------------ */

/*
 * A scan's way through queued, running and its result, as three steps. The
 * store records when a worker first took the scan (startedAt): a scan that
 * failed, was cancelled or was stopped ran if it has one, and never ran if it
 * has none, which is said as not reached, never as done.
 */
export const STEP_STATES = Object.freeze(['done', 'current', 'next', 'skipped'] as const);
export type StepState = (typeof STEP_STATES)[number];
export interface ScanStep {
  readonly label: string;
  readonly state: StepState;
}
const step = (label: string, state: StepState): ScanStep => Object.freeze({ label, state });
const RESULT = 'Result';
export function scanSteps(scan: Pick<Scan, 'state' | 'startedAt'>): readonly ScanStep[] {
  const { state } = scan;
  if (state === 'queued') return [step('Queued', 'current'), step('Running', 'next'), step(RESULT, 'next')];
  if (state === 'running') return [step('Queued', 'done'), step('Running', 'current'), step(RESULT, 'next')];
  if (state === 'succeeded') return [step('Queued', 'done'), step('Running', 'done'), step(stateLabel(state), 'current')];
  return [step('Queued', 'done'), step('Running', scan.startedAt ? 'done' : 'skipped'), step(stateLabel(state), 'current')];
}

/* ---- Stage, attempts and what to do next ---------------------------------------- */

const STAGE_LABELS: Readonly<Record<ScanStage, string>> = Object.freeze({
  queued: 'waiting in the queue', claimed: 'starting', listing: 'listing the repository\'s files', reading: 'reading files',
  analysing: 'analysing the code', scanning: 'checking the rules', publishing: 'publishing the result', finished: 'finished'
});
export const stageLabel = (stage: ScanStage): string => STAGE_LABELS[stage];

/* Where a scan still going is, with the worker's own count when it gave one: "Reading files: 120 of 600." Never a percentage. */
export function stageText(scan: Scan): string | null {
  if (!isActive(scan.state) || !scan.stage) return null;
  const words = stageLabel(scan.stage);
  const said = `${words.charAt(0).toUpperCase()}${words.slice(1)}`;
  return scan.progress ? `${said}: ${scan.progress.done} of ${scan.progress.total}.` : `${said}.`;
}

/*
 * Where a queued scan stands among its own workspace's: "3 ahead", or the first of them; null for any other scan, or
 * from a service that does not say. Workspaces take turns, so the first of one's own may still wait for another's.
 */
export function aheadText(scan: Pick<Scan, 'state' | 'queuedAhead'>): string | null {
  if (scan.state !== 'queued' || scan.queuedAhead === undefined) return null;
  return scan.queuedAhead === 0 ? 'first of this workspace\'s queued scans' : `${scan.queuedAhead} ahead`;
}

/*
 * Why a queued scan is not being taken up, when the service knows: it takes no scanner, none has asked it for work for a
 * while, or every place is taken. A scanner asks every few seconds while it is free, and not while it scans, so a long
 * silence is said as both things it can be. Null when a scan is only waiting its turn, and for any scan not queued.
 */
const QUIET_MS = 60_000;
export function queueText(scan: Pick<Scan, 'state' | 'queue' | 'observedAt'>): string | null {
  const { queue } = scan;
  if (scan.state !== 'queued' || !queue) return null;
  if (!queue.workers) return 'No scanner is set up for this service, so a queued scan stays queued until its operator sets one up.';
  if (queue.workerAskedAt === null) return 'No scanner has asked for work since the service last started. The scan starts once one does.';
  const quiet = scan.observedAt ? Date.parse(scan.observedAt) - Date.parse(queue.workerAskedAt) : 0;
  if (quiet > QUIET_MS) return `No scanner has asked for work for ${elapsedText(queue.workerAskedAt, scan.observedAt)}: every scanner is busy with another scan, or has stopped.`;
  return queue.full ? `All ${queue.atOnce} places for running scans are taken. A queued scan starts when one is free, and workspaces take turns.` : null;
}

/* "Attempt 2 of 3", once a worker has taken the scan; null before, or from a service that does not say. */
export function attemptText(scan: Scan): string | null {
  if (scan.attempts === null || scan.maxAttempts === null || scan.attempts < 1) return null;
  return `Attempt ${scan.attempts} of ${scan.maxAttempts}`;
}

/*
 * A running scan whose attempt stopped answering (lapseOf): tried again from scan.retryAt, or not, for want of attempts
 * or because a cancel was asked. scanSentence, said beside it, says when, or that the scan will end with no result, so
 * neither is said twice.
 */
export function retryText(scan: Scan): string | null {
  const lapse = lapseOf(scan);
  if (!lapse) return null;
  const where = scan.failedStage ? ` while ${stageLabel(scan.failedStage)}` : '';
  if (lapse === 'waiting') return `The last attempt stopped answering${where}. It will be tried again.`;
  if (scan.maxAttempts === null || scan.attempts === null) return `The last attempt stopped answering${where}.`;
  return scan.attempts >= scan.maxAttempts
    ? `The last attempt stopped answering${where}, and it was the last of ${scan.maxAttempts}.`
    : `The last attempt stopped answering${where}, and the scan was asked to stop.`;
}

/* Where a scan that did not succeed stopped; null when it succeeded, is still going, or the stage was not recorded. */
export function stoppedText(scan: Scan): string | null {
  if (scan.state === 'succeeded' || isActive(scan.state)) return null;
  if (!scan.startedAt) return 'It never started running.';
  return scan.failedStage ? `It stopped while ${stageLabel(scan.failedStage)}.` : null;
}

/* What the owner can do about a scan that did not succeed, by why it ended; null otherwise. */
const RECOVERIES: Readonly<Record<string, string>> = Object.freeze({
  attempts_spent: 'Scan again. If it stops at the same stage again, the repository may need more time or memory than the scanner has, and the files it did read are not a result.',
  time_budget: 'Scan again for a new time budget. If it runs out again, the repository needs more time than a scan is given.',
  budget_exceeded: 'Scan again. If it goes past its budget again, the repository is larger than a scan may read.',
  source_unavailable: 'Check the GitHub connection on Integrations, then scan again.',
  engine_error: 'Scan again. If it fails the same way, report it with the scan\'s id.',
  worker_failed: 'Scan again. If it fails the same way, report it with the scan\'s id.',
  publication_invalid: 'Scan again. If it fails the same way, report it with the scan\'s id.',
  cancelled: 'Scan again when you want a result.'
});
const FENCED_RECOVERY = 'Check that the repository is still selected and its connection verified on Integrations, then scan again.';
export function recoveryText(scan: Scan): string | null {
  if (scan.state === 'succeeded' || isActive(scan.state)) return null;
  if (scan.state === 'fenced') return FENCED_RECOVERY;
  return (scan.reason ? RECOVERIES[scan.reason] : undefined) ?? 'Scan again to get a result.';
}

/*
 * A scan's way through its stages, each with the time the store recorded for it where it kept one: the request
 * (queued), the first claim (claimed), the tree listed (listing), the stage it is at now (stageAt), and the end. A scan
 * that did not succeed stops at the stage its latest attempt reached; the stages after it were not reached, and when
 * that stage was not recorded the rest is said to be unrecorded, never done.
 */
export const TIMELINE_STATES = Object.freeze(['done', 'current', 'stopped', 'skipped', 'next', 'unrecorded'] as const);
export type TimelineState = (typeof TIMELINE_STATES)[number];
export interface TimelineStage { readonly stage: ScanStage; readonly state: TimelineState; readonly at: string | null }
const END = 'finished';
const WORK = SCAN_STAGES.filter(stage => stage !== END);

function recordedAt(scan: Scan, stage: ScanStage): string | null {
  if (stage === 'queued') return scan.requestedAt;
  if (stage === 'claimed') return scan.startedAt;
  if (stage === 'listing') return scan.listedAt;
  if (stage === END) return scan.finishedAt;
  return stage === scan.stage ? scan.stageAt : null;
}

function reachedAt(scan: Scan): number {
  if (isActive(scan.state)) {
    const fallback = scan.startedAt ? 'claimed' : 'queued';
    return WORK.indexOf(scan.stage && scan.stage !== END ? scan.stage : fallback);
  }
  if (scan.failedStage && scan.failedStage !== END) return WORK.indexOf(scan.failedStage);
  return scan.startedAt ? -1 : 0;
}

export function stageTimeline(scan: Scan): readonly TimelineStage[] {
  const at = (stage: ScanStage, state: TimelineState): TimelineStage => Object.freeze({ stage, state, at: recordedAt(scan, stage) });
  if (scan.state === 'succeeded') return [...WORK.map(stage => at(stage, 'done')), at(END, 'done')];
  const reached = reachedAt(scan);
  if (isActive(scan.state)) {
    /* Lapsed: the last attempt stopped at its stage; nothing is in progress until a next attempt, if any. */
    const reachedState: TimelineState = lapseOf(scan) ? 'stopped' : 'current';
    return [...WORK.map((stage, index) => {
      if (index < reached) return at(stage, 'done');
      return at(stage, index === reached ? reachedState : 'next');
    }), at(END, 'next')];
  }
  /* Ended without a result: where it stopped, if recorded, and what it never reached; the end is the stop. */
  if (reached < 0) {
    const claimed = WORK.indexOf('claimed');
    return [...WORK.map((stage, index) => at(stage, index <= claimed ? 'done' : 'unrecorded')), at(END, 'stopped')];
  }
  return [...WORK.map((stage, index) => {
    if (index < reached) return at(stage, 'done');
    return at(stage, index === reached ? 'stopped' : 'skipped');
  }), at(END, 'stopped')];
}

const TIMELINE_WORDS: Readonly<Record<TimelineState, string>> = Object.freeze({
  done: 'done', current: 'in progress', stopped: 'stopped here', skipped: 'not reached', next: 'to come', unrecorded: 'not recorded'
});
export const timelineWord = (state: TimelineState): string => TIMELINE_WORDS[state];
const STAGE_TITLES: Readonly<Record<ScanStage, string>> = Object.freeze({
  queued: 'Queued', claimed: 'Claimed by a worker', listing: 'Files listed', reading: 'Files read', analysing: 'Code analysed',
  scanning: 'Rules checked', publishing: 'Result published', finished: 'Ended'
});
export const stageTitle = (stage: ScanStage): string => STAGE_TITLES[stage];

/* An earlier attempt of a scan still going stopped somewhere: said once a later attempt runs, and not for a lapsed one (retryText says that). */
export function earlierAttemptText(scan: Scan): string | null {
  if (!isActive(scan.state) || lapseOf(scan) || !scan.failedStage || (scan.attempts ?? 0) <= 1) return null;
  return `An earlier attempt stopped while ${stageLabel(scan.failedStage)}; this is attempt ${scan.attempts}${scan.maxAttempts ? ` of ${scan.maxAttempts}` : ''}.`;
}

/* How long a scan waited to start, and how long it has run or ran: from the service's own times, its clock for a scan still going, to its lapse for one that stopped answering. */
export function queuedFor(scan: Scan): string | null {
  return elapsedText(scan.requestedAt, scan.startedAt ?? (scan.state === 'queued' ? scan.observedAt : null));
}
export function ranFor(scan: Scan): string | null {
  return scan.startedAt ? elapsedText(scan.startedAt, scan.finishedAt ?? scan.lapsedAt ?? scan.observedAt) : null;
}

/* How much of a whole a part is, from 0 to 1, for a meter drawn beside its numbers; null when there is no whole to draw. */
export const meterOf = (part: number, whole: number): number | null => (whole > 0 ? Math.min(Math.max(part, 0) / whole, 1) : null);

const MS_PER_SECOND = 1_000;
const SECONDS_PER_MINUTE = 60;
const MINUTES_PER_HOUR = 60;
const SECONDS_PER_HOUR = SECONDS_PER_MINUTE * MINUTES_PER_HOUR;
/* "3 min" rather than "3 min 0 s". */
const andThen = (whole: string, part: number, unit: string): string => (part > 0 ? `${whole} ${part} ${unit}` : whole);

/*
 * How long from one instant to another, in words: null while there is no second instant, or when either cannot be read
 * or the second is before the first.
 */
export function elapsedText(from: string, to: string | null): string | null {
  if (to === null) return null;
  const ms = Date.parse(to) - Date.parse(from);
  return Number.isFinite(ms) && ms >= 0 ? secondsText(Math.floor(ms / MS_PER_SECOND)) : null;
}
/* So many whole seconds, in words. */
export function secondsText(seconds: number): string {
  if (seconds < 1) return 'under a second';
  if (seconds < SECONDS_PER_MINUTE) return `${seconds} s`;
  if (seconds < SECONDS_PER_HOUR) return andThen(`${Math.floor(seconds / SECONDS_PER_MINUTE)} min`, seconds % SECONDS_PER_MINUTE, 's');
  return andThen(`${Math.floor(seconds / SECONDS_PER_HOUR)} h`, Math.floor((seconds % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE), 'min');
}

const COMPLETE_LOOK: Look = Object.freeze({ tone: 'good', glyph: 'check' });
const INCOMPLETE_LOOK: Look = Object.freeze({ tone: 'serious', glyph: 'alert' });
/* Coverage is good only when every eligible file was read; anything less needs a look. */
export const coverageLook = (complete: boolean): Look => (complete ? COMPLETE_LOOK : INCOMPLETE_LOOK);

/* Reasons that only repeat the state say nothing more; the rest in words, and one with no words here as recorded. */
const ECHOES = new Set(['admitted', 'requested', 'queued', 'running', 'published', 'cancelled']);
const SCAN_REASONS: Readonly<Record<string, string>> = Object.freeze({
  attempts_spent: 'It was tried as many times as a scan may be, and did not finish.',
  budget_exceeded: 'It went past the budget a scan is given.',
  time_budget: 'It ran out of the time a scan is given.',
  out_of_time: 'It ran out of the time a scan is given.',
  engine_error: 'The scanner stopped on an error.',
  source_unavailable: 'The repository\'s files could not be read from GitHub.',
  worker_failed: 'The worker running it failed.',
  cancel_requested: 'Cancelling it was asked for.',
  proof_stale: 'Its connection was last verified more than a day ago.',
  requester_not_member: 'The person who asked for it is no longer a member of this workspace.',
  no_authority: 'The workspace no longer has access to the repository.',
  authority_changed: 'Access to the repository changed while it waited or ran.'
});
export function scanReasonText(reason: string | null): string | null {
  if (!reason || ECHOES.has(reason)) return null;
  return SCAN_REASONS[reason] ?? `The service recorded the reason as "${reason}".`;
}

/* A commit as it is shown, git's own short length; the full one stays available beside it. */
const SHORT_COMMIT = 7;
/* A size in the units a person reads: bytes, then KiB and MiB to one decimal. */
const KIB = 1024;
export function sizeText(bytes: number): string {
  if (bytes < KIB) return `${bytes} ${bytes === 1 ? 'byte' : 'bytes'}`;
  const kib = bytes / KIB;
  return kib < KIB ? `${kib.toFixed(1)} KiB` : `${(kib / KIB).toFixed(1)} MiB`;
}

/* What the broker recorded, from its own numbers: what it released, what it was asked for and kept, and the findings it gave no text for. */
export function brokerLines(broker: BrokerRecord): readonly string[] {
  const listed = `${broker.filesListed} ${broker.filesListed === 1 ? 'file' : 'files'}`;
  const lines = [`The broker released the text of ${broker.filesReleased} of the ${listed} listed at this commit (${sizeText(broker.bytesReleased)}), and nothing else.`];
  const kept = ([
    [broker.filesWithheld, 'too large'], [broker.filesNotText, 'not text'], [broker.filesUnavailable, 'not available from GitHub'],
    [broker.filesUnanswered, 'asked for and never answered']
  ] as const).filter(([count]) => count > 0).map(([count, why]) => `${count} ${why}`);
  if (kept.length) lines.push(`Not released: ${joined(kept)}.`);
  const named = broker.findingsWithoutReleasedText;
  if (named > 0) lines.push(`${named === 1 ? '1 finding names a file' : `${named} findings name files`} whose text was not released: found from the file listing alone.`);
  return lines;
}

/* A digest as it is shown: enough of it to tell two apart; the full one stays available beside it. */
const SHORT_DIGEST = 12;
export const shortDigest = (digest: string): string => digest.slice(0, SHORT_DIGEST);

export const shortCommit = (commit: string): string => commit.slice(0, SHORT_COMMIT);

const SEVERITY_LABELS: Readonly<Record<Severity, string>> = Object.freeze({ critical: 'Critical', serious: 'Serious', warning: 'Warning' });
export const severityLabel = (severity: Severity): string => SEVERITY_LABELS[severity];

/* Uranus's categories by their labels; a category with no label here is shown as named. */
const CATEGORY_LABELS: Readonly<Record<string, string>> = Object.freeze({
  'supply-chain': 'Supply chain', code: 'Code security', access: 'Access control', secrets: 'Secrets',
  dependencies: 'Dependencies', infrastructure: 'Infrastructure', hygiene: 'Project hygiene', licences: 'Licences'
});
export const categoryLabel = (category: string): string => (Object.hasOwn(CATEGORY_LABELS, category) ? CATEGORY_LABELS[category] : null) ?? (category || 'Uncategorised');

export function verdictLabel(verdict: string): string {
  if (verdict === 'confirmed') return 'Confirmed';
  if (verdict === 'needs-validation') return 'Needs validation';
  return verdict || 'Not stated';
}

/* Where a finding is: path:line, the path alone, or null when the rule names no file. */
export function locationOf(finding: Finding): string | null {
  if (!finding.path) return null;
  return finding.line === null ? finding.path : `${finding.path}:${finding.line}`;
}

export interface SeverityGroup {
  readonly severity: Severity;
  readonly label: string;
  readonly findings: readonly Finding[];
}

/* Findings by severity, most severe first, each group in the service's order; a severity with none is left out. */
export function groupFindings(findings: readonly Finding[]): readonly SeverityGroup[] {
  return SEVERITIES
    .map(severity => ({ severity, label: SEVERITY_LABELS[severity], findings: findings.filter(one => one.severity === severity) }))
    .filter(group => group.findings.length > 0);
}

const files = (count: number): string => `${count} ${count === 1 ? 'file' : 'files'}`;
const was = (count: number): string => (count === 1 ? 'was' : 'were');
const joined = (parts: readonly string[]): string => (parts.length > 1 ? `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}` : parts[0] ?? '');

/*
 * Skipped files by the key the service counts them under. Budget, size and
 * time are eligible files left unread; files left out by the scanner's own
 * rules are not eligible; the rest are tree entries the scan did not follow
 * (apps/api/src/modules/uranus/application/scan-worker.ts).
 */
const UNREAD: Readonly<Record<string, (count: number) => string>> = Object.freeze({
  budget: count => `${count} ${was(count)} past the scan's file budget`,
  oversize: count => `${count} ${was(count)} too large to read`,
  time_budget: count => `${count} ${was(count)} left unread when the scan's time ran short`,
  slow_to_read: count => `${count} ${was(count)} held back, as reading ${count === 1 ? 'it' : 'them'} did not end in time`
});
const NOT_ELIGIBLE = 'excluded';
const NOT_FOLLOWED: Readonly<Record<string, (count: number) => string>> = Object.freeze({
  symlink: count => `${count} symbolic ${count === 1 ? 'link' : 'links'}`,
  submodule: count => `${count} ${count === 1 ? 'submodule' : 'submodules'}`,
  unsupported_entry: count => `${count} ${count === 1 ? 'entry' : 'entries'} of a kind the scanner does not read`
});

/*
 * The limits the numbers do not already say, in words; one with no words here is shown as recorded.
 * SAID_BY_NUMBERS: "tree_truncated" and "skipped_budget" match; "findings_truncated" does not.
 * https://regex101.com/?flavor=javascript&regex=%5E(tree_truncated%7Cunreadable_files%7Cskipped_.%2B)%24&testString=skipped_budget%0Afindings_truncated
 */
const SAID_BY_NUMBERS = /^(tree_truncated|unreadable_files|skipped_.+)$/;
const LIMITS: Readonly<Record<string, string>> = Object.freeze({
  dependency_advisories_not_checked: 'Dependencies were listed but not checked against any advisory database.',
  dependency_advisories_incomplete: 'Some dependency advisory lookups were not answered, so the advisory check is incomplete.',
  dependency_licences_not_checked: 'The licences of dependencies were not checked, except those a lockfile states.',
  dependency_licences_incomplete: 'Some licence lookups were not answered, so the licence check is incomplete.',
  dependency_registry_not_checked: 'Whether each dependency exists in its public registry was not checked.',
  dependency_registry_incomplete: 'Some registry lookups were not answered, so a dependency that does not exist may not be listed.',
  findings_truncated: 'Not every finding could be published: the least severe were held back.',
  secrets_truncated: 'The credential search of a file, or of the repository, stopped at its bound: there may be more credentials than are listed.',
  secrets_files_not_read: 'Some key files, such as .pem or .npmrc, were found by name and not searched for credentials.',
  secrets_not_listed: 'Values that look like credentials were found and are not listed as findings.',
  analysis_time_limit: 'The data-flow trace stopped at its time limit: files it did not reach were checked against the rules only.',
  analysis_memory_limit: 'The data-flow trace stopped at its memory limit: files it did not reach were checked against the rules only.'
});
const limitText = (limit: string): string => LIMITS[limit] ?? `Limit recorded: ${limit}`;
/* The one limit that is no gap in what was read: credentials found and set aside. */
const NOT_LISTED = 'secrets_not_listed';
export const setsAside = (limits: readonly string[]): boolean => limits.includes(NOT_LISTED);
/* A scan with no credential pass has the engine's own findings, which pass over these without a word. */
const SILENT = 'Credentials in test files, and those waived in the source, are not reported by this scan.';
/* Said of a scan from before what the repository waives, in its code or its policy file, was listed. */
const WAIVED_OUT = 'Findings waived in the code were left out of this scan: a new one lists them.';
/* The limit with its numbers, where the scan kept them. */
function notListedText({ secrets }: Coverage): string {
  const parts = [
    ...(secrets?.waived ? [`${secrets.waived} waived in the source`] : []),
    ...(secrets?.inTestPaths ? [`${secrets.inTestPaths} in test files that may be made up`] : [])
  ];
  return parts.length ? `${limitText(NOT_LISTED).replace('.', ':')} ${joined(parts)}.` : limitText(NOT_LISTED);
}
/* Each limit in a few words, for a summary of many scans; one with no words here as recorded. */
const LIMIT_SHORT: Readonly<Record<string, string>> = Object.freeze({
  skipped_budget: 'files past the budget not read', skipped_oversize: 'files too large not read', tree_truncated: 'file listing cut short',
  skipped_slow_to_read: 'files too slow to read held back',
  unreadable_files: 'files that could not be read', dependency_advisories_not_checked: 'advisories not checked',
  dependency_advisories_incomplete: 'advisory check incomplete', dependency_licences_not_checked: 'licences not checked',
  dependency_licences_incomplete: 'licence check incomplete', dependency_registry_not_checked: 'registries not asked',
  dependency_registry_incomplete: 'registry check incomplete', findings_truncated: 'least severe findings held back',
  secrets_truncated: 'credential search cut short', secrets_files_not_read: 'key files not searched', secrets_not_listed: 'credentials set aside'
});
export const limitShort = (limit: string): string => LIMIT_SHORT[limit] ?? limit.replaceAll('_', ' ');

/* The engine's selection classes, by what they hold; a class with no label here is shown as named. */
const CLASS_LABELS: Readonly<Record<string, string>> = Object.freeze({
  manifests: 'Manifests and build files', locks_and_pipelines: 'Lockfiles, migrations and pipelines', application_source: 'Application source',
  supporting_source: 'Tests, examples and tooling', scripts_and_config: 'Scripts and configuration'
});
export const classLabel = (name: string): string => CLASS_LABELS[name] ?? name;
const INELIGIBLE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  excluded: 'vendored or generated', unsupported: 'of a kind the scanner does not read', size_unknown: 'with no size listed',
  not_followed: 'links and submodules not followed'
});
/* Why the rest of the tree is not eligible, in words, leaving out reasons with none. */
export function ineligibleLine(ineligible: Readonly<Record<string, number>>): string | null {
  const parts = Object.entries(ineligible).filter(([, count]) => count > 0).map(([reason, count]) => `${count} ${INELIGIBLE_LABELS[reason] ?? reason}`);
  return parts.length ? `Not eligible: ${joined(parts)}.` : null;
}

/* Complete only when the coverage says so and its own numbers agree: every eligible file read, the listing whole. */
export function isComplete(coverage: Coverage): boolean {
  return coverage.complete && !coverage.treeTruncated && coverage.read >= coverage.eligible && coverage.unreadable === 0;
}

export interface CoverageStatement {
  readonly complete: boolean;
  readonly headline: string;
  readonly details: readonly string[];
}

/* What was and was not read, from the coverage's own numbers: one headline, and the facts under it. */
export function coverageStatement(coverage: Coverage): CoverageStatement {
  const skipped = Object.entries(coverage.skipped).filter(([, count]) => count > 0);
  const counted = `${coverage.read} of ${coverage.eligible} eligible ${coverage.eligible === 1 ? 'file' : 'files'} ${was(coverage.read)} read, from ${files(coverage.filesInTree)} in the repository's tree.`;
  const excluded = coverage.skipped[NOT_ELIGIBLE] ?? 0;
  const outside = excluded > 0 ? [`${files(excluded)} ${was(excluded)} outside what the scanner reads, by its own file rules.`] : [];
  const others = skipped.filter(([key]) => key !== NOT_ELIGIBLE && !UNREAD[key]);
  const unfollowed = others.map(([key, count]) => NOT_FOLLOWED[key]?.(count) ?? `${count} skipped as ${key}`);
  const notFollowed = others.length ? `${joined(unfollowed)} in the tree ${was(others.reduce((sum, [, count]) => sum + count, 0))} not followed.` : null;
  const limits = [
    ...(coverage.secrets || setsAside(coverage.limits) ? [] : [SILENT]), ...(coverage.waived ? [] : [WAIVED_OUT]),
    ...coverage.limits.filter(limit => !SAID_BY_NUMBERS.test(limit)).map(limit => (limit === NOT_LISTED ? notListedText(coverage) : limitText(limit)))
  ];
  if (isComplete(coverage) && !notFollowed) {
    return { complete: true, headline: 'Complete: every eligible file was read.', details: [counted, ...outside, ...limits] };
  }
  const missed = Math.max(coverage.eligible - coverage.read, 0);
  const unread = skipped.filter(([key]) => UNREAD[key]).map(([key, count]) => UNREAD[key]?.(count) ?? '');
  const reasons = coverage.unreadable > 0 ? [...unread, `${coverage.unreadable} could not be read`] : unread;
  const truncated = 'GitHub cut the file listing short, so files that were never listed were not analysed.';
  const held = coverage.limits.includes('findings_truncated');
  /* Where each headline stands below, so a fact said as the headline is not said again under it. */
  const NOT_FOLLOWED_AT = 1;
  const TRUNCATED_AT = NOT_FOLLOWED_AT + 1;
  const HELD_AT = TRUNCATED_AT + 1;
  const headlines: readonly (readonly [boolean, string])[] = [
    [missed > 0, `Incomplete: ${files(missed)} ${was(missed)} not analysed${reasons.length ? ` because ${joined(reasons)}` : ''}.`],
    [notFollowed !== null, `Incomplete: ${notFollowed ?? ''}`],
    [coverage.treeTruncated, `Incomplete: ${truncated}`],
    [held, `Incomplete: ${limitText('findings_truncated')}`],
    [true, 'Incomplete: the scanner reported that it did not analyse the whole repository.']
  ];
  const at = headlines.findIndex(([applies]) => applies);
  const headline = headlines[at]?.[1] ?? '';
  const more = [
    ...(notFollowed && at !== NOT_FOLLOWED_AT ? [notFollowed] : []),
    ...(coverage.treeTruncated && at !== TRUNCATED_AT ? [truncated] : []),
    ...limits.filter(line => !(held && at === HELD_AT && line === limitText('findings_truncated')))
  ];
  return { complete: false, headline, details: [counted, ...outside, ...more] };
}

/*
 * The one sentence a finished scan's result is summed up in; null for a scan
 * that has not finished, whose state says it all. No findings over complete
 * coverage says exactly that; over anything less it says it is not a clean
 * result.
 */
export function resultSummary(detail: ScanDetail): string | null {
  if (detail.scan.state !== 'succeeded') return null;
  const count = detail.findings.length;
  const complete = detail.coverage !== null && coverageStatement(detail.coverage).complete;
  if (count === 0) {
    const older = detail.coverage?.waived === false ? ` ${WAIVED_OUT}` : '';
    if (complete && detail.coverage && setsAside(detail.coverage.limits)) {
      return `No findings are listed. Every eligible file was read, and values that look like credentials were found and set aside.${older}`;
    }
    if (complete) return `${older ? 'No findings are listed.' : 'No findings.'} Every eligible file was read.${older}`;
    return detail.coverage === null
      ? 'No findings were reported, but coverage was not, so this is not a clean result.'
      : `No findings ${older ? 'are listed ' : ''}in the files that were read. Coverage was incomplete, so this is not a clean result.${older}`;
  }
  const parts = groupFindings(detail.findings).map(group => `${group.findings.length} ${group.severity}`);
  const said = `${count} ${count === 1 ? 'finding' : 'findings'}: ${parts.join(', ')}.`;
  return complete ? said : `${said} Coverage was incomplete, so there may be more.`;
}
