/*
 * The workspace Overview's figures (NX-6): the next steps, each one's state read from the workspace's own data; where
 * each selected repository stands, from its latest scan and what that scan read; open findings by repository; and the
 * most recent scans. No DOM here.
 *
 * Nothing is called clean that was not read in full. A repository whose latest scan failed, stopped, or read only part
 * of the tree says so, and the findings counted for it stay those of its latest finished scan (the standing's own
 * rule, standing-model.ts): a failed scan does not wipe out what an earlier one found, and a finding the latest scan
 * did not see is not counted as fixed. Every count is given with what it is out of.
 *
 * Where each repository stands is read here from its latest scan (scan-model.ts). The standing may later carry each
 * asset's status itself; `latestFrom` is then the one place that changes, and the rows read the same.
 */
import { isActive, isComplete } from '../code-security/scan-model.ts';
import type { Scan, ScanDetail, Severity } from '../code-security/scan-model.ts';
import { statusOf } from '../code-security/standing-model.ts';
import type { Standing } from '../code-security/standing-model.ts';
import type { Look, Overview, Repository } from '../assets/assets-model.ts';

/* At most this many selected repositories are asked about for the Overview: one list and one scan each. */
export const OVERVIEW_REPOSITORIES = 12;
export const RECENT_SCANS = 5;
export const RECENT_EVENTS = 6;

/* ---- Where each selected repository stands ---------------------------------------- */

export const REPOSITORY_STATES = Object.freeze(['complete', 'incomplete', 'finished', 'running', 'failed', 'stopped', 'never'] as const);
export type RepositoryState = (typeof REPOSITORY_STATES)[number];

/* A repository's latest scan, and what it read when it finished (null when that was not reported or not read). */
export interface Latest { readonly scan: Scan | null; readonly detail: ScanDetail | null }

export function repositoryState(latest: Latest | undefined): RepositoryState {
  const scan = latest?.scan ?? null;
  if (!scan) return 'never';
  if (isActive(scan.state)) return 'running';
  if (scan.state === 'failed') return 'failed';
  if (scan.state !== 'succeeded') return 'stopped';
  const coverage = latest?.detail?.scan.scanId === scan.scanId ? latest.detail.coverage : undefined;
  if (coverage === undefined) return 'finished';
  return coverage && isComplete(coverage) ? 'complete' : 'incomplete';
}

const STATE_WORDS: Readonly<Record<RepositoryState, string>> = Object.freeze({
  complete: 'Complete scan', incomplete: 'Incomplete scan', finished: 'Scan finished', running: 'Scanning', failed: 'Last scan failed',
  stopped: 'Last scan stopped', never: 'Not scanned yet'
});
const STATE_LOOKS: Readonly<Record<RepositoryState, Look>> = Object.freeze({
  complete: { tone: 'good', glyph: 'check' }, incomplete: { tone: 'serious', glyph: 'alert' }, finished: { tone: 'neutral', glyph: 'dash' },
  running: { tone: 'info', glyph: 'dot' }, failed: { tone: 'critical', glyph: 'cross' }, stopped: { tone: 'serious', glyph: 'stop' }, never: { tone: 'pending', glyph: 'ring' }
});
export const repositoryStateWord = (state: RepositoryState): string => STATE_WORDS[state];
export const repositoryStateLook = (state: RepositoryState): Look => STATE_LOOKS[state];

export interface RepositoryRow {
  readonly assetId: string;
  readonly fullName: string;
  readonly state: RepositoryState;
  readonly scan: Scan | null;
  /* Open findings at the repository's latest finished scan, by severity; null when it has no finished scan. */
  readonly open: Readonly<Record<Severity, number>> | null;
  readonly openTotal: number;
}

/*
 * Each repository's latest scan, from its list of scans (newest first, as the service lists them), with the detail
 * read for that scan when there is one.
 */
export function latestFrom(lists: ReadonlyMap<string, readonly Scan[]>, details: ReadonlyMap<string, ScanDetail>): ReadonlyMap<string, Latest> {
  return new Map([...lists].map(([assetId, scans]) => {
    const scan = scans[0] ?? null;
    return [assetId, { scan, detail: scan ? details.get(scan.scanId) ?? null : null }];
  }));
}

/* The selected repositories, each with where it stands; most open first, then by name. */
export function repositoryRows(selected: readonly Repository[], standing: Standing | null, latest: ReadonlyMap<string, Latest>): readonly RepositoryRow[] {
  return selected.map(repository => {
    const tracked = standing ? standing.tracked.filter(one => one.assetId === repository.assetId) : [];
    const open = tracked.filter(one => statusOf(one) === 'open');
    const counts = { critical: 0, serious: 0, warning: 0 };
    open.forEach(one => { counts[one.severity] += 1; });
    const state = repositoryState(latest.get(repository.assetId));
    const finished = tracked.length > 0 || state === 'complete' || state === 'incomplete' || state === 'finished';
    return {
      assetId: repository.assetId, fullName: repository.fullName, state, scan: latest.get(repository.assetId)?.scan ?? null,
      open: finished ? counts : null, openTotal: open.length
    };
  }).sort((a, b) => b.openTotal - a.openTotal || a.fullName.localeCompare(b.fullName));
}

/* ---- Coverage, counted ------------------------------------------------------------------- */

export interface CoverageCounts {
  /* Repositories listed by a verified connection: what could be selected. */
  readonly listed: number;
  readonly selected: number;
  /* Selected repositories with a finished scan. */
  readonly scanned: number;
  readonly complete: number;
  readonly incomplete: number;
  readonly failed: number;
  readonly never: number;
}

export function coverageCounts(overview: Overview, rows: readonly RepositoryRow[]): CoverageCounts {
  const verified = new Set(overview.connections.filter(one => one.state === 'verified').map(one => one.connectionId));
  const count = (...states: readonly RepositoryState[]): number => rows.filter(one => states.includes(one.state)).length;
  return {
    listed: overview.repositories.filter(one => one.presence === 'listed' && verified.has(one.connectionId)).length,
    selected: rows.length,
    scanned: rows.filter(one => one.open !== null).length,
    complete: count('complete'),
    incomplete: count('incomplete'),
    failed: count('failed', 'stopped'),
    never: count('never')
  };
}

/* ---- The next steps ---------------------------------------------------------------------- */

export const STEP_IDS = Object.freeze(['connect', 'choose', 'scan', 'review'] as const);
export type StepId = (typeof STEP_IDS)[number];
export type StepState = 'done' | 'current' | 'upcoming' | 'attention' | 'unavailable';

export interface NextStep {
  readonly id: StepId;
  readonly title: string;
  readonly state: StepState;
  /* What the data says about the step, in a sentence. */
  readonly detail: string;
  /* Where the step is taken, and the words of the link there; null when there is nowhere to go. */
  readonly to: string | null;
  readonly action: string;
}

export interface StepInputs {
  /* Whether each page the steps lead to is open in this workspace. */
  readonly open: { readonly integrations: boolean; readonly assets: boolean; readonly code: boolean; readonly findings: boolean };
  readonly overview: Overview | null;
  readonly rows: readonly RepositoryRow[] | null;
  readonly standing: Standing | null;
}

const plural = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;
const NOT_OFFERED = 'Not offered by this deployment.';

interface Draft { readonly id: StepId; readonly title: string; readonly state: Exclude<StepState, 'current' | 'upcoming'> | 'todo'; readonly detail: string; readonly to: string | null; readonly action: string }

function connectStep(input: StepInputs): Draft {
  const base = { id: 'connect' as const, title: 'Connect GitHub', to: '/workspace/management/integrations' };
  if (!input.open.integrations) return { ...base, state: 'unavailable', detail: NOT_OFFERED, to: null, action: '' };
  const connections = input.overview?.connections ?? [];
  const verified = connections.filter(one => one.state === 'verified');
  if (verified.length) return { ...base, state: 'done', detail: `${plural(verified.length, 'connection', 'connections')} verified, read-only.`, action: 'Manage' };
  if (connections.some(one => one.state !== 'revoked')) return { ...base, state: 'attention', detail: 'A connection needs to be verified again.', action: 'Verify in Integrations' };
  return { ...base, state: 'todo', detail: 'Install the read-only GitHub App on the repositories you choose.', action: 'Connect GitHub' };
}

function chooseStep(input: StepInputs): Draft {
  const base = { id: 'choose' as const, title: 'Choose repositories', to: '/workspace/assets' };
  if (!input.open.assets) return { ...base, state: 'unavailable', detail: NOT_OFFERED, to: null, action: '' };
  const listed = input.overview?.repositories.filter(one => one.presence === 'listed').length ?? 0;
  const selected = input.overview?.repositories.filter(one => one.selected).length ?? 0;
  if (selected) return { ...base, state: 'done', detail: `${selected} of ${plural(listed, 'listed repository', 'listed repositories')} selected for scanning.`, action: 'Change' };
  return { ...base, state: 'todo', detail: listed ? `None of ${plural(listed, 'listed repository', 'listed repositories')} is selected yet.` : 'Repositories appear here once GitHub lists them.', action: 'Select repositories' };
}

function scanStep(input: StepInputs): Draft {
  const base = { id: 'scan' as const, title: 'Run a first scan', to: '/workspace/security/code' };
  if (!input.open.code) return { ...base, state: 'unavailable', detail: NOT_OFFERED, to: null, action: '' };
  const rows = input.rows ?? [];
  const scanned = rows.filter(one => one.open !== null).length;
  const failed = rows.filter(one => one.state === 'failed' || one.state === 'stopped').length;
  if (scanned) {
    const partly = rows.filter(one => one.state === 'incomplete').length;
    const said = `${scanned} of ${plural(rows.length, 'selected repository', 'selected repositories')} scanned`;
    const caveats = [partly ? `${partly} incomplete` : '', failed ? `${failed} with a failed last scan` : ''].filter(Boolean);
    return { ...base, state: caveats.length ? 'attention' : 'done', detail: caveats.length ? `${said}; ${caveats.join(', ')}.` : `${said}, every eligible file read.`, action: 'Open Code review' };
  }
  if (failed) return { ...base, state: 'attention', detail: `The last scan of ${plural(failed, 'repository', 'repositories')} failed, so nothing has been assessed.`, action: 'See why' };
  if (rows.some(one => one.state === 'running')) return { ...base, state: 'todo', detail: 'A scan is running.', action: 'Follow it' };
  return { ...base, state: 'todo', detail: 'Nothing has been scanned, so nothing has been assessed yet.', action: 'Start a scan' };
}

function reviewStep(input: StepInputs, scanned: boolean): Draft {
  const base = { id: 'review' as const, title: 'Review findings', to: '/workspace/findings' };
  if (!input.open.findings) return { ...base, state: 'unavailable', detail: NOT_OFFERED, to: null, action: '' };
  const standing = input.standing;
  if (!standing || !scanned || standing.assetsScanned === 0) return { ...base, state: 'todo', detail: 'Findings are reviewed once a scan has finished.', action: 'Open Findings' };
  const open = standing.tracked.filter(one => statusOf(one) === 'open').length;
  const decided = standing.tracked.length - open;
  if (open) return { ...base, state: 'todo', detail: `${plural(open, 'open finding', 'open findings')} to decide on; ${decided} decided.`, action: 'Review findings' };
  const partly = (input.rows ?? []).some(one => one.state !== 'complete');
  return {
    ...base, state: partly ? 'attention' : 'done', action: 'Open Findings',
    detail: partly ? 'Nothing open in what was read; not every repository was read in full.' : `Nothing open at the latest scans; ${decided} decided.`
  };
}

/*
 * The four steps from connecting GitHub to reviewing findings. The first still to do is the current one; a step that
 * needs attention says so in its own place, and does not hold back the steps after it.
 */
export function nextSteps(input: StepInputs): readonly NextStep[] {
  const drafts = [connectStep(input), chooseStep(input)];
  const scan = scanStep(input);
  const review = reviewStep(input, (input.rows ?? []).some(one => one.open !== null));
  const all = [...drafts, scan, review];
  const at = all.findIndex(one => one.state === 'todo');
  return all.map((one, index): NextStep => {
    if (one.state !== 'todo') return { ...one, state: one.state };
    return { ...one, state: index === at ? 'current' : 'upcoming' };
  });
}

/* ---- Recent scans ------------------------------------------------------------------------- */

/* Every scan of the lists given, newest first, at most `limit`. */
export function recentScans(lists: readonly (readonly Scan[])[], limit: number = RECENT_SCANS): readonly Scan[] {
  return lists.flat().sort((a, b) => Date.parse(b.requestedAt) - Date.parse(a.requestedAt) || a.fullName.localeCompare(b.fullName)).slice(0, limit);
}
