/*
 * The workspace Overview's figures (NX-6): the next steps, each one's state read from the workspace's own data; where
 * each selected repository stands, from the per-asset assessment the findings answer carries (standing-model.ts);
 * open findings by repository; coverage counted out of what it could be; and each repository's latest scan. No DOM here.
 *
 * Nothing is called clean that was not read in full. A repository whose latest scan failed, stopped, is still going,
 * or read only part of the tree says so, and the findings counted for it stay those of its latest scan that finished
 * with a result (the standing's own rule): a failed scan does not wipe out what an earlier one found, and a finding the
 * latest scan did not see is not counted as fixed. Every count is given with what it is out of.
 */
import type { KnownCount } from '../code-security/known-model.ts';
import { setsAside, type Severity } from '../code-security/scan-model.ts';
import { assetStanding, assess, coverageComplete, isCounted, statusOf } from '../code-security/standing-model.ts';
import type { AssetStatus, ScanRecord, Standing, StaleReason, SucceededScan } from '../code-security/standing-model.ts';
import type { Overview } from '../assets/assets-model.ts';
import { SITES_PAGE, isRead, provable } from '../sites/sites-model.ts';
import type { SiteList, SiteSeverity } from '../sites/sites-model.ts';

export const RECENT_SCANS = 5;
export const RECENT_EVENTS = 6;

/* ---- Where each selected repository stands ---------------------------------------- */

export interface RepositoryRow {
  readonly assetId: string;
  readonly fullName: string;
  readonly status: AssetStatus;
  /* Why what is shown may not be current; empty when it is. */
  readonly stale: readonly StaleReason[];
  readonly latest: ScanRecord | null;
  /* The latest scan that finished with a result, which the counts are from; null when there is none. */
  readonly result: SucceededScan | null;
  readonly complete: boolean;
  /* Open findings at that result, by severity; null when there is no result and nothing is tracked. */
  readonly open: Readonly<Record<Severity, number>> | null;
  readonly openTotal: number;
  /* What the deployment's feed of advisories says of its packages, beside its findings; null where none judged it. */
  readonly known: KnownCount | null;
}

/* The repositories counted now (selected, and still listed by their installation), each with where it stands; most open first, then by name. */
export function repositoryRows(standing: Standing, now: Date): readonly RepositoryRow[] {
  return standing.assets.filter(isCounted).map(asset => {
    const { status, staleReasons } = assetStanding(asset, now);
    const tracked = standing.tracked.filter(one => one.assetId === asset.assetId);
    const open = tracked.filter(one => statusOf(one) === 'open');
    const counts = { critical: 0, serious: 0, warning: 0 };
    open.forEach(one => { counts[one.severity] += 1; });
    const result = asset.latestSucceeded;
    return {
      assetId: asset.assetId, fullName: asset.fullName, status, stale: staleReasons, latest: asset.latestScan, result,
      complete: Boolean(result && coverageComplete(result.coverage)), open: result || tracked.length ? counts : null, openTotal: open.length,
      known: asset.known
    };
  }).sort((a, b) => b.openTotal - a.openTotal || a.fullName.localeCompare(b.fullName));
}

/* ---- Coverage, counted ------------------------------------------------------------------- */

export interface CoverageCounts {
  /*
   * Repositories GitHub lists, under any connection: selected is counted over the same (a connection fenced to stale keeps
   * its repositories selected, assets.rs). Null when the connections were not read.
   */
  readonly listed: number | null;
  readonly selected: number;
  /* Selected repositories with a scan that finished with a result, whatever scan came after. */
  readonly scanned: number;
  /*
   * Selected repositories whose latest scan finished with a result read in full, and in part: by the latest scan, as the
   * coverage split counts them, so with unsuccessful, inProgress and neverScanned they add up to selected.
   */
  readonly complete: number;
  readonly partial: number;
  /* Selected repositories whose latest scan failed, was cancelled or was stopped. */
  readonly unsuccessful: number;
  readonly inProgress: number;
  readonly neverScanned: number;
  /* Selected repositories whose shown result may not be current (a newer scan did not finish, or is going, or it is old). */
  readonly stale: number;
  /* Selected or scanned before, no longer selected or listed: kept, not counted. */
  readonly notCounted: number;
}

export function coverageCounts(overview: Overview | null, standing: Standing, now: Date): CoverageCounts {
  const assessment = assess(standing, now);
  const { byStatus } = assessment;
  const stale = standing.assets.filter(isCounted).filter(asset => assetStanding(asset, now).stale).length;
  return {
    listed: overview ? overview.repositories.filter(one => one.presence === 'listed').length : null,
    selected: assessment.counted,
    scanned: assessment.withResult,
    complete: byStatus.zero_findings + byStatus.findings,
    partial: byStatus.partial,
    unsuccessful: byStatus.failed + byStatus.cancelled + byStatus.fenced,
    inProgress: byStatus.queued + byStatus.in_progress,
    neverScanned: byStatus.not_scanned,
    stale,
    notCounted: assessment.notCounted
  };
}

/*
 * The selected repositories by where their latest scan left them, for a bar and its legend: read in full, read in part,
 * a last scan that did not finish, a scan going, never scanned. Each repository is in exactly one part, so the parts sum
 * to the selected count; a part with none is left out of the bar and kept in the legend.
 */
export const COVERAGE_PARTS = Object.freeze(['complete', 'partial', 'unsuccessful', 'running', 'never'] as const);
export type CoveragePart = (typeof COVERAGE_PARTS)[number];
const UNSUCCESSFUL: ReadonlySet<AssetStatus> = new Set(['failed', 'cancelled', 'fenced']);
export function coveragePart(row: RepositoryRow): CoveragePart {
  if (row.status === 'queued' || row.status === 'in_progress') return 'running';
  if (row.status === 'not_scanned') return 'never';
  if (UNSUCCESSFUL.has(row.status)) return 'unsuccessful';
  return row.complete ? 'complete' : 'partial';
}
/*
 * Dependency advisories by each repository's latest result, from that result's own coverage limits (ADR-114 §4): checked
 * in full, in part, or not at all (no consent, lookups off, or nothing asked). A repository with no result is not counted.
 */
export interface AdvisoryCounts { readonly withResult: number; readonly checked: number; readonly incomplete: number; readonly notChecked: number }
export function advisoryCounts(rows: readonly RepositoryRow[]): AdvisoryCounts {
  const limits = rows.flatMap(row => (row.result ? [row.result.coverage.limits] : []));
  const notChecked = limits.filter(one => one.includes('dependency_advisories_not_checked')).length;
  const incomplete = limits.filter(one => !one.includes('dependency_advisories_not_checked') && one.includes('dependency_advisories_incomplete')).length;
  return { withResult: limits.length, checked: limits.length - notChecked - incomplete, incomplete, notChecked };
}
export function advisorySentence(counts: AdvisoryCounts): string {
  if (!counts.withResult) return 'Dependency advisories: no repository has a result yet, so none is checked.';
  const parts = [`checked in full for ${counts.checked}`, `in part for ${counts.incomplete}`, `not checked for ${counts.notChecked}`];
  return `Dependency advisories, at the latest result of ${counts.withResult} ${counts.withResult === 1 ? 'repository' : 'repositories'}: ${parts.join(', ')}. A repository is checked only with its owner's consent, and only where the service looks them up.`;
}

export function coverageSplit(rows: readonly RepositoryRow[]): Readonly<Record<CoveragePart, number>> {
  const counts = { complete: 0, partial: 0, unsuccessful: 0, running: 0, never: 0 };
  rows.forEach(row => { counts[coveragePart(row)] += 1; });
  return counts;
}

/*
 * Domains and sites, counted out of what they could be: the names kept that are proven, the checks approved for proven
 * names whose last answer still stands, and what those answers showed, by severity. A check with no current answer is
 * counted as such and never as clean, and an answer that no longer stands lends no finding here.
 */
export interface SiteFigures {
  readonly names: number;
  readonly proven: number;
  readonly approved: number;
  readonly current: number;
  readonly findings: Readonly<Record<SiteSeverity, number>>;
  /* Names nothing is read of any more here: suspended by the operator, or not among those this deployment reads. */
  readonly stopped: number;
}
export function siteFigures(list: SiteList): SiteFigures {
  const kept = list.sites.filter(one => one.state !== 'removed');
  const proven = kept.filter(one => one.state === 'verified');
  const standing = proven.flatMap(site => {
    const allowed = site.policy && !site.policy.expired ? site.policy.classes : [];
    const current = allowed.filter(one => site.checks.some(check => check.class === one && check.current));
    return [{ allowed: allowed.length, current: current.length, findings: site.findings.filter(one => current.includes(one.class)) }];
  });
  const sum = (of: (one: (typeof standing)[number]) => number): number => standing.reduce((total, one) => total + of(one), 0);
  const rated = (severity: SiteSeverity): number => sum(one => one.findings.filter(finding => finding.severity === severity).length);
  return {
    names: kept.length, proven: proven.length, approved: sum(one => one.allowed), current: sum(one => one.current),
    findings: { high: rated('high'), medium: rated('medium'), low: rated('low') }, stopped: kept.filter(one => !isRead(one)).length
  };
}
/* What the figures do and do not say, in a sentence. */
export function siteSentence(figures: SiteFigures, checks: SiteList['checks']): string {
  if (checks === 'off') return 'This deployment does not read sites, so nothing here has been checked. That is not a clean result.';
  const stopped = figures.stopped ? ` Nothing more is read of ${plural(figures.stopped, 'name', 'names')}: suspended by the operator, or not read by this deployment.` : '';
  if (!figures.approved) return `No check is approved for a proven name, so nothing has been read of any site.${stopped}`;
  const missing = figures.approved - figures.current;
  const said = missing ? `${plural(missing, 'approved check has', 'approved checks have')} no current answer, which is not a clean result.`
    : 'Every approved check has a current answer. They read only what a site publishes, not whether it can be attacked.';
  return `${said}${stopped}`;
}

/* ---- The next steps ---------------------------------------------------------------------- */

export const STEP_IDS = Object.freeze(['connect', 'choose', 'scan', 'review', 'register', 'prove', 'approve'] as const);
export type StepId = (typeof STEP_IDS)[number];
export type StepState = 'done' | 'current' | 'upcoming' | 'attention' | 'unavailable' | 'unknown';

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
  readonly open: { readonly integrations: boolean; readonly assets: boolean; readonly code: boolean; readonly findings: boolean; readonly sites: boolean };
  readonly overview: Overview | null;
  readonly rows: readonly RepositoryRow[] | null;
  readonly standing: Standing | null;
  readonly sites: SiteList | null;
}

const plural = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;
const NOT_OFFERED = 'Not offered by this deployment.';

interface Draft { readonly id: StepId; readonly title: string; readonly state: Exclude<StepState, 'current' | 'upcoming'> | 'todo'; readonly detail: string; readonly to: string | null; readonly action: string }
/* A step whose page is open but whose read is still out or failed (the page says which): not known, with nothing to do. */
const notRead = (what: string): Pick<Draft, 'state' | 'detail' | 'to' | 'action'> => ({ state: 'unknown', detail: `Not known: ${what} have not been read.`, to: null, action: '' });
const ASSETS = 'the connected assets';
const FINDINGS = 'the findings';

function connectStep(input: StepInputs): Draft {
  const base = { id: 'connect' as const, title: 'Connect GitHub', to: '/workspace/management/integrations' };
  if (!input.open.integrations) return { ...base, state: 'unavailable', detail: NOT_OFFERED, to: null, action: '' };
  if (!input.overview) return { ...base, ...notRead(ASSETS) };
  const connections = input.overview.connections;
  const verified = connections.filter(one => one.state === 'verified');
  if (verified.length) return { ...base, state: 'done', detail: `${plural(verified.length, 'connection', 'connections')} verified, read-only.`, action: 'Manage' };
  if (connections.some(one => one.state !== 'revoked')) return { ...base, state: 'attention', detail: 'A connection needs to be verified again.', action: 'Verify in Integrations' };
  return { ...base, state: 'todo', detail: 'Install the read-only GitHub App on the repositories you choose.', action: 'Connect GitHub' };
}

function chooseStep(input: StepInputs): Draft {
  const base = { id: 'choose' as const, title: 'Choose repositories', to: '/workspace/assets' };
  if (!input.open.assets) return { ...base, state: 'unavailable', detail: NOT_OFFERED, to: null, action: '' };
  if (!input.overview) return { ...base, ...notRead(ASSETS) };
  const listed = input.overview.repositories.filter(one => one.presence === 'listed').length;
  const selected = input.overview.repositories.filter(one => one.selected && one.presence === 'listed').length;
  if (selected) return { ...base, state: 'done', detail: `${selected} of ${plural(listed, 'listed repository', 'listed repositories')} selected for scanning.`, action: 'Change' };
  return { ...base, state: 'todo', detail: listed ? `None of ${plural(listed, 'listed repository', 'listed repositories')} is selected yet.` : 'Repositories appear here once GitHub lists them.', action: 'Select repositories' };
}

function scanStep(input: StepInputs): Draft {
  const base = { id: 'scan' as const, title: 'Run a first scan', to: '/workspace/security/code' };
  if (!input.open.code) return { ...base, state: 'unavailable', detail: NOT_OFFERED, to: null, action: '' };
  if (!input.rows) return { ...base, ...notRead(FINDINGS) };
  const { rows } = input;
  const split = coverageSplit(rows);
  const scanned = rows.filter(one => one.result).length;
  if (scanned) {
    const said = `${scanned} of ${plural(rows.length, 'selected repository', 'selected repositories')} scanned`;
    const caveats = [
      split.partial ? `${split.partial} read in part` : '', split.unsuccessful ? `${split.unsuccessful} with a last scan that did not finish` : '',
      split.running ? `${split.running} scanning` : '', split.never ? `${split.never} never scanned` : ''
    ].filter(Boolean);
    return { ...base, state: caveats.length ? 'attention' : 'done', detail: caveats.length ? `${said}; ${caveats.join(', ')}.` : `${said}, every eligible file read.`, action: 'Open Code review' };
  }
  if (split.unsuccessful) return { ...base, state: 'attention', detail: `The last scan of ${plural(split.unsuccessful, 'repository', 'repositories')} did not finish, so nothing has been assessed.`, action: 'See why' };
  if (split.running) return { ...base, state: 'todo', detail: 'A scan is running.', action: 'Follow it' };
  return { ...base, state: 'todo', detail: 'Nothing has been scanned, so nothing has been assessed yet.', action: 'Start a scan' };
}

function reviewStep(input: StepInputs, scanned: boolean): Draft {
  const base = { id: 'review' as const, title: 'Review findings', to: '/workspace/findings' };
  if (!input.open.findings) return { ...base, state: 'unavailable', detail: NOT_OFFERED, to: null, action: '' };
  const standing = input.standing;
  if (!standing) return { ...base, ...notRead(FINDINGS) };
  if (!scanned || standing.assetsScanned === 0) return { ...base, state: 'todo', detail: 'Findings are reviewed once a scan has finished.', action: 'Open Findings' };
  const open = standing.tracked.filter(one => statusOf(one) === 'open').length;
  const decided = standing.tracked.length - open;
  if (open) return { ...base, state: 'todo', detail: `${plural(open, 'open finding', 'open findings')} to decide on; ${decided} decided.`, action: 'Review findings' };
  const rows = input.rows ?? [];
  const look = { ...base, state: 'attention' as const, action: 'Open Findings' };
  if (rows.some(one => !one.complete)) return { ...look, detail: 'Nothing open in what was read; not every repository was read in full.' };
  const aside = rows.filter(one => setsAside(one.result?.coverage.limits ?? [])).length;
  if (aside) return { ...look, detail: `Nothing open at the latest scans, but values that look like credentials were set aside in ${plural(aside, 'repository', 'repositories')}.` };
  return { ...look, state: 'done', detail: `Nothing open at the latest scans; ${decided} decided.` };
}

const SITES = 'the domains and sites';
const siteStep = <Id extends StepId>(id: Id, title: string): { readonly id: Id; readonly title: string; readonly to: string } => ({ id, title, to: SITES_PAGE });

function registerStep(input: StepInputs): Draft {
  const base = siteStep('register', 'Add a domain or site');
  if (!input.sites) return { ...base, ...notRead(SITES) };
  const kept = input.sites.sites.filter(one => one.state !== 'removed').length;
  return kept ? { ...base, state: 'done', detail: `${plural(kept, 'name', 'names')} registered.`, action: 'Manage' }
    : { ...base, state: 'todo', detail: 'Register a domain or host you control. It needs no connection to GitHub.', action: 'Add a name' };
}

/* Where this deployment reads no site, control can never be proven here: that is the deployment's state, not a step left undone. */
const CHECKS_OFF = 'This deployment does not read sites, so nothing can be proven or checked here yet.';

function proveStep(input: StepInputs): Draft {
  const base = siteStep('prove', 'Prove you control it');
  if (!input.sites) return { ...base, ...notRead(SITES) };
  if (input.sites.checks === 'off') return { ...base, state: 'unavailable', detail: CHECKS_OFF, to: null, action: '' };
  const all = input.sites.sites.filter(one => one.state !== 'removed');
  /* Only a name read here can be proven here: a suspended one is not a step left for its owner to do. */
  const kept = all.filter(provable);
  if (all.length && !kept.length) return { ...base, state: 'unavailable', detail: 'None of the registered names can be proven here now. Open one to see why.', to: null, action: '' };
  const proven = kept.filter(one => one.state === 'verified').length;
  if (kept.some(one => one.state === 'expired')) return { ...base, state: 'attention', detail: 'A proof has lapsed, so its checks have stopped until control is proven again.', action: 'Prove again' };
  if (kept.length && proven === kept.length) return { ...base, state: 'done', detail: `${proven} of ${plural(kept.length, 'name', 'names')} proven.`, action: 'Manage' };
  return { ...base, state: 'todo', detail: kept.length ? `${proven} of ${plural(kept.length, 'name', 'names')} proven.` : 'With a DNS record, or a file served from the site.', action: 'Prove control' };
}

function approveStep(input: StepInputs): Draft {
  const base = siteStep('approve', 'Approve passive checks');
  if (!input.sites) return { ...base, ...notRead(SITES) };
  if (input.sites.checks === 'off') return { ...base, state: 'unavailable', detail: CHECKS_OFF, to: null, action: '' };
  const proven = input.sites.sites.filter(one => one.state === 'verified');
  const approved = proven.filter(one => one.policy && !one.policy.expired).length;
  if (proven.length && approved === proven.length) return { ...base, state: 'done', detail: `Approved for ${approved} of ${plural(proven.length, 'proven name', 'proven names')}.`, action: 'Manage' };
  return { ...base, state: 'todo', detail: proven.length ? `Approved for ${approved} of ${plural(proven.length, 'proven name', 'proven names')}.` : 'Nothing is read of a site until you say what, how often and until when.', action: 'Choose the checks' };
}

/* How many of the steps offered here are done; while any step's read is out or failed, not known rather than counted not done. */
export function stepsDone(steps: readonly NextStep[]): string {
  if (steps.some(one => one.state === 'unknown')) return 'Not known how many are done';
  return `${steps.filter(one => one.state === 'done').length} of ${steps.filter(one => one.state !== 'unavailable').length} done`;
}

/*
 * The four steps from connecting GitHub to reviewing findings; or, where this deployment serves domains and sites and no
 * repositories, the three from a name to its checks: steps nobody here can take are not listed as work. Served beside
 * repositories, sites add their first step alone. The first still to do is the current one; a step that needs attention
 * says so in its own place, and does not hold back the steps after it.
 */
export function nextSteps(input: StepInputs): readonly NextStep[] {
  const { sites, assets, integrations } = input.open;
  const code = [connectStep(input), chooseStep(input), scanStep(input), reviewStep(input, (input.rows ?? []).some(one => one.result !== null))];
  const alone = sites && !assets && !integrations;
  const all = alone ? [registerStep(input), proveStep(input), approveStep(input)] : [...code, ...(sites ? [registerStep(input)] : [])];
  const at = all.findIndex(one => one.state === 'todo');
  return all.map((one, index): NextStep => {
    if (one.state !== 'todo') return { ...one, state: one.state };
    return { ...one, state: index === at ? 'current' : 'upcoming' };
  });
}

/* ---- Each repository's latest scan ------------------------------------------------------- */

export interface RecentScan { readonly assetId: string; readonly fullName: string; readonly scan: ScanRecord }

/* Each repository's latest scan, newest first, at most `limit`. */
export function recentScans(rows: readonly RepositoryRow[], limit: number = RECENT_SCANS): readonly RecentScan[] {
  return rows.flatMap(row => (row.latest ? [{ assetId: row.assetId, fullName: row.fullName, scan: row.latest }] : []))
    .sort((a, b) => Date.parse(b.scan.requestedAt) - Date.parse(a.scan.requestedAt) || a.fullName.localeCompare(b.fullName)).slice(0, limit);
}
