/*
 * The workspace's assessment as exports (NX-6 section 6): what was assessed, not only what was found.
 *
 * One scope is built from the findings answer (standing-model.ts) and every format is drawn from it, so JSON, the
 * assessment CSV and SARIF name the same repositories, the same findings and the same counts:
 *
 *   - in scope is every repository selected now and still listed by its installation, as the per-asset assessment
 *     names it (at most the service's first 1,000); one selected before or scanned and no longer selected or listed
 *     is named as left out, with why, and nothing of it is counted;
 *   - each repository carries where its latest scan left it (not scanned, in progress, failed, cancelled, stopped,
 *     partial, zero findings, findings), why its result may not be current, its latest scan whatever its end, its
 *     latest result with that result's coverage and limits, and why its latest scan did not finish when it did not;
 *   - findings are each in-scope repository's latest result's, with the commit, engine, ruleset and trace they were
 *     published under, and the day each is due and whether its advisories were checked (findingFacts, which every
 *     format reads); a finding the latest result did not see over incomplete coverage is "not seen, not fixed", and one
 *     its rules no longer report is "rules changed", which is not fixed either.
 *
 * SARIF 2.1.0 has one run per scan invocation that ended: each repository's latest result, and its latest scan as
 * well when that ended newer without a result. A run says whether the tool ran (invocations[0].executionSuccessful),
 * when, and what limited it (toolExecutionNotifications): a warning for each coverage limit of an incomplete result, a
 * note for a limit of a complete one, an error with the reason for a failed, cancelled or stopped scan, which has no
 * results. A complete result with no finding has results: []. A decided finding is a result with a suppression and
 * its justification; one not seen over incomplete coverage is a result of kind "open". A repository never scanned
 * has no run, because nothing ran; JSON and the CSV list it.
 *
 * No source text is in any export: the answer holds none. A file name is built from fixed words and the date alone.
 */
import { top25Of } from '../../../../../packages/contracts/src/cwe-top25.ts';
import { SEVERITIES, limitShort, scanReasonText, stateSentence } from './scan-model.ts';
import type { Severity } from './scan-model.ts';
import {
  assetStanding, coverageComplete, csvCell, findingFacts, headState, resolvedSentence, roleLabel, staleLabel, statusLabel, statusOf, waivedSentence
} from './standing-model.ts';
import type { AssetStanding, FindingFacts, Resolved, ResolvedState, ScanRecord, Standing, Tracked } from './standing-model.ts';

export const ASSESSMENT_SCHEMA = 'nebulavisory.assessment/1';
/*
 * The most an export holds of each list: the repositories the service lists at most, and the findings of an answer cut
 * short with the rest asked for by repository (FindingsPage.tsx). An export is bounded whatever it is given.
 */
const ASSETS_MAX = 1_000;
const FINDINGS_MAX = 20_000;
const NOT_SEEN_MAX = 5_000;
export const EXPORT_MAX = Object.freeze({ assets: ASSETS_MAX, findings: FINDINGS_MAX, notSeen: NOT_SEEN_MAX });

/* A finding with the facts every format gives beside it. */
export interface Exported { readonly finding: Tracked; readonly facts: FindingFacts }

/* An in-scope repository, with its findings and what its latest result did not see. */
export interface AssessedAsset extends AssetStanding {
  readonly findings: readonly Exported[];
  readonly resolved: readonly Resolved[];
}

export interface AssessmentScope {
  readonly generatedAt: Date;
  readonly workspaceId: string | null;
  readonly assets: readonly AssessedAsset[];
  /* Selected before or scanned, and no longer selected or listed: named, not assessed. */
  readonly excluded: readonly AssetStanding[];
  readonly findings: readonly Exported[];
  readonly resolved: readonly Resolved[];
  readonly truncated: { readonly assets: boolean; readonly findings: boolean; readonly notSeen: boolean };
}

const byAsset = <T>(rows: readonly T[], assetOf: (row: T) => string): Map<string, T[]> => {
  const out = new Map<string, T[]>();
  rows.forEach(one => {
    const held = out.get(assetOf(one));
    if (held) held.push(one); else out.set(assetOf(one), [one]);
  });
  return out;
};

/* The scope every export is drawn from. A finding of a repository not in scope (left out, or past the list's end) is in none. */
export function assessmentScope(standing: Standing, generatedAt: Date, workspaceId: string | null = null): AssessmentScope {
  const all = standing.assets.map(asset => assetStanding(asset, generatedAt));
  const inScope = all.filter(one => one.counted);
  const kept = inScope.slice(0, EXPORT_MAX.assets);
  const ids = new Set(kept.map(one => one.asset.assetId));
  const findings = standing.tracked.filter(one => ids.has(one.assetId));
  const resolved = standing.resolved.filter(one => ids.has(one.assetId));
  const heldFindings = findings.slice(0, EXPORT_MAX.findings).map(finding => ({ finding, facts: findingFacts(standing, finding, generatedAt) }));
  const heldResolved = resolved.slice(0, EXPORT_MAX.notSeen);
  const found = byAsset(heldFindings, one => one.finding.assetId);
  const missed = byAsset(heldResolved, one => one.assetId);
  return {
    generatedAt, workspaceId,
    assets: kept.map(one => ({ ...one, findings: found.get(one.asset.assetId) ?? [], resolved: missed.get(one.asset.assetId) ?? [] })),
    excluded: all.filter(one => !one.counted),
    findings: heldFindings, resolved: heldResolved,
    truncated: {
      assets: standing.assetsTruncated || inScope.length > kept.length,
      findings: standing.trackedTruncated || findings.length > heldFindings.length,
      notSeen: standing.resolvedTruncated || resolved.length > heldResolved.length
    }
  };
}

/* ---- What each repository holds ------------------------------------------------------------ */

const UNSUCCESSFUL: ReadonlySet<string> = new Set(['failed', 'cancelled', 'fenced']);

export interface Failure {
  readonly state: ScanRecord['state']; readonly reason: string; readonly reasonText: string; readonly failedStage: ScanRecord['failedStage'];
}
/* Why the latest scan has no result, when it ended without one. */
export function failureOf(asset: AssetStanding): Failure | null {
  const latest = asset.asset.latestScan;
  if (!latest || !UNSUCCESSFUL.has(latest.state)) return null;
  return { state: latest.state, reason: latest.reason, reasonText: scanReasonText(latest.reason) ?? stateSentence(latest.state), failedStage: latest.failedStage };
}

export interface FindingCounts {
  readonly open: Readonly<Record<Severity, number>>;
  readonly acceptedRisk: number;
  readonly falsePositive: number;
  /* Open past its day, near it, and open with no day known, which is never on time. */
  readonly overdue: number;
  readonly dueSoon: number;
  readonly dueUnknown: number;
  /* Open or decided, with advisories the scan's own lookups did not check. */
  readonly advisoriesNotChecked: number;
  /* Seen before, not seen by a latest result that did not read the repository in full: not fixed. */
  readonly notSeen: number;
  /* Seen before, and not reported by the rules of a latest result that did read it in full: not fixed. */
  readonly rulesChanged: number;
  /* Not found by a result since that read the repository in full under the same rules. */
  readonly noLongerFound: number;
}
export function findingCounts(asset: AssessedAsset): FindingCounts {
  const open = asset.findings.filter(({ finding }) => statusOf(finding) === 'open');
  const gone = (state: ResolvedState): number => asset.resolved.filter(one => one.state === state).length;
  return {
    open: Object.fromEntries(SEVERITIES.map(severity => [severity, open.filter(({ finding }) => finding.severity === severity).length])) as Record<Severity, number>,
    acceptedRisk: asset.findings.filter(({ finding }) => statusOf(finding) === 'accepted_risk').length,
    falsePositive: asset.findings.filter(({ finding }) => statusOf(finding) === 'false_positive').length,
    overdue: open.filter(({ facts }) => facts.dueState === 'overdue').length,
    dueSoon: open.filter(({ facts }) => facts.dueState === 'due_soon').length,
    dueUnknown: open.filter(({ facts }) => facts.dueState === 'none').length,
    advisoriesNotChecked: asset.findings.filter(({ facts }) => facts.advisoryCheck === 'not_checked').length,
    notSeen: gone('not_seen'), rulesChanged: gone('rules_changed'), noLongerFound: gone('no_longer_found')
  };
}

/*
 * The counts, over the repositories in scope except listed and selected, which are over every repository the
 * assessment names. The nine by status (notScanned .. withFindings) add up to assessed; scanned (has a result),
 * complete (that result read the repository in full) and stale cut across them.
 */
export function assessmentCounts(scope: AssessmentScope): Readonly<Record<string, number>> {
  const every = [...scope.assets, ...scope.excluded];
  const status = (one: AssetStanding['status']): number => scope.assets.filter(asset => asset.status === one).length;
  const results = scope.assets.filter(one => one.asset.latestSucceeded);
  return {
    listed: every.filter(one => one.asset.presence === 'listed').length,
    selected: every.filter(one => one.asset.selected).length,
    assessed: scope.assets.length,
    excluded: scope.excluded.length,
    scanned: results.length,
    complete: results.filter(one => one.asset.latestSucceeded && coverageComplete(one.asset.latestSucceeded.coverage)).length,
    stale: scope.assets.filter(one => one.stale).length,
    notScanned: status('not_scanned'), queued: status('queued'), inProgress: status('in_progress'), failed: status('failed'), cancelled: status('cancelled'),
    fenced: status('fenced'), partial: status('partial'), zeroFindings: status('zero_findings'), withFindings: status('findings')
  };
}

/*
 * The repositories in scope as a reader is told them: each in one part by its latest scan, so the parts add up to
 * what was assessed. A result read in full under a newer scan that failed is that scan's part; 'not current' cuts across.
 */
export function scopeParts(counts: Readonly<Record<string, number>>): string[] {
  const read = (key: string): number => counts[key] ?? 0;
  const parts: readonly (readonly [number, string])[] = [
    [read('zeroFindings') + read('withFindings'), 'read in full'], [read('partial'), 'read in part'], [read('failed'), 'last scan failed'],
    [read('cancelled'), 'last scan cancelled'], [read('fenced'), 'last scan stopped'], [read('queued'), 'queued'], [read('inProgress'), 'scanning'], [read('notScanned'), 'never scanned']
  ];
  return parts.filter(([count]) => count > 0).map(([count, words]) => `${count} ${words}`);
}

/* The engine the assessed scans ran: its name and version when they all name one (null when none or several), and every ruleset digest. */
function engineOf(scope: AssessmentScope): { readonly name: string | null; readonly version: string | null; readonly rulesetDigests: readonly string[] } {
  const records = scope.assets.flatMap(one => [one.asset.latestScan, one.asset.latestSucceeded]).filter((one): one is ScanRecord => one !== null);
  const only = (values: readonly string[]): string | null => (new Set(values).size === 1 ? values[0] ?? null : null);
  return {
    name: only(records.map(one => one.engine)), version: only(records.map(one => one.engineVersion)),
    rulesetDigests: [...new Set(records.map(one => one.rulesetDigest).filter((one): one is string => one !== null))].sort()
  };
}

/* Each says that it is not a fix, unless a whole scan under the same rules did not find it. */
const NOT_SEEN_STATUS: Readonly<Record<ResolvedState, string>> = Object.freeze({
  no_longer_found: 'no_longer_found', rules_changed: 'rules_changed_not_fixed', not_seen: 'not_seen_not_fixed'
});
const notSeenStatus = (one: Resolved): string => NOT_SEEN_STATUS[one.state];

/* ---- JSON ------------------------------------------------------------------------------------ */

const INCLUDES = 'Every repository selected now and listed by its installation, as the service assesses them: its latest scan whatever its end, '
  + 'its latest result with that result\'s coverage and limits, and that result\'s findings. A finding not seen by a latest result that did not '
  + 'read the repository in full is not fixed.';

export function toAssessmentJson(scope: AssessmentScope): Record<string, unknown> {
  const engines = new Map(scope.assets.map(one => [one.asset.assetId, one.asset.latestSucceeded]));
  return {
    schema: ASSESSMENT_SCHEMA,
    generatedAt: scope.generatedAt.toISOString(),
    scope: {
      workspace: scope.workspaceId, includes: INCLUDES, filters: null,
      excluded: scope.excluded.map(one => ({
        assetId: one.asset.assetId, fullName: one.asset.fullName, selected: one.asset.selected, presence: one.asset.presence,
        reasons: one.staleReasons.filter(reason => reason === 'not_selected' || reason === 'removed')
      }))
    },
    counts: assessmentCounts(scope),
    engine: engineOf(scope),
    truncated: scope.truncated,
    assets: scope.assets.map(one => {
      const result = one.asset.latestSucceeded;
      return {
        assetId: one.asset.assetId, fullName: one.asset.fullName, defaultBranch: one.asset.defaultBranch, presence: one.asset.presence,
        selected: one.asset.selected, authorityCurrent: one.asset.authorityCurrent, status: one.status, stale: one.stale, staleReasons: one.staleReasons,
        head: one.asset.head, headState: headState(one.asset), latestScan: one.asset.latestScan,
        latestSucceeded: result ? { ...result, coverage: { ...result.coverage, readInFull: coverageComplete(result.coverage) } } : null,
        failure: failureOf(one), findings: findingCounts(one)
      };
    }),
    findings: scope.findings.map(({ finding, facts }) => {
      const result = engines.get(finding.assetId);
      return {
        ...finding, ...facts, status: statusOf(finding), engine: result && result.scanId === finding.scanId ? result.engine : null,
        /* The rank in the evidence has no year and is of 2025. This is each edition's, by name. */
        cweTop25: top25Of(finding.evidence?.standards?.cwe ?? '')
      };
    }),
    notSeenInLatestScan: scope.resolved.map(one => ({ ...one, status: notSeenStatus(one) }))
  };
}

/* ---- The assessment summary CSV: one row per repository in scope, findings or not ------------------------ */

export const ASSESSMENT_CSV_COLUMNS = Object.freeze([
  'asset', 'asset_id', 'presence', 'selected', 'status', 'stale', 'stale_reasons', 'latest_scan_id', 'latest_scan_state', 'latest_scan_reason',
  'failed_stage', 'failure', 'latest_requested_at', 'latest_started_at', 'latest_finished_at', 'result_scan_id', 'result_commit',
  'result_finished_at', 'engine', 'engine_version', 'ruleset_digest', 'read_in_full', 'eligible', 'read', 'unreadable', 'oversize',
  'unsupported', 'limits', 'open_critical', 'open_serious', 'open_warning', 'accepted_risk', 'false_positive', 'not_seen',
  'truncated_assets', 'truncated_findings', 'truncated_not_seen',
  'overdue', 'due_soon', 'due_unknown', 'advisories_not_checked', 'rules_changed', 'no_longer_found', 'head_commit', 'head_checked_at', 'head_state'
]);

const yesNo = (value: boolean): string => (value ? 'yes' : 'no');

export function toAssessmentCsv(scope: AssessmentScope): string {
  const rows = scope.assets.map(one => {
    const { latestScan: latest, latestSucceeded: result } = one.asset;
    const failure = failureOf(one);
    const counts = findingCounts(one);
    return [
      one.asset.fullName, one.asset.assetId, one.asset.presence, yesNo(one.asset.selected), one.status, yesNo(one.stale), one.staleReasons.join(' '),
      latest?.scanId, latest?.state, latest?.reason, latest?.failedStage, failure?.reasonText, latest?.requestedAt, latest?.startedAt,
      latest?.finishedAt, result?.scanId, result?.commit, result?.finishedAt, result?.engine, result?.engineVersion, result?.rulesetDigest,
      result ? yesNo(coverageComplete(result.coverage)) : '', result?.coverage.eligible, result?.coverage.read, result?.coverage.unreadable,
      result?.coverage.oversize, result?.coverage.unsupported, result?.coverage.limits.join(' '), counts.open.critical, counts.open.serious,
      counts.open.warning, counts.acceptedRisk, counts.falsePositive, counts.notSeen,
      yesNo(scope.truncated.assets), yesNo(scope.truncated.findings), yesNo(scope.truncated.notSeen),
      counts.overdue, counts.dueSoon, counts.dueUnknown, counts.advisoriesNotChecked, counts.rulesChanged, counts.noLongerFound,
      one.asset.head?.sha, one.asset.head?.checkedAt, headState(one.asset)
    ].map(csvCell).join(',');
  });
  return `${[ASSESSMENT_CSV_COLUMNS.map(csvCell).join(','), ...rows].join('\r\n')}\r\n`;
}

/* ---- SARIF 2.1.0 ------------------------------------------------------------------------------ */

const SARIF_LEVELS: Readonly<Record<Severity, string>> = Object.freeze({ critical: 'error', serious: 'error', warning: 'warning' });
const SARIF_BASE = 'REPOROOT';
/* A repository path as a SARIF URI reference: each segment percent-encoded, the slashes kept. */
export const uriOf = (path: string): string => path.split('/').map(encodeURIComponent).join('/');
const location = (path: string, line: number | null): Record<string, unknown> => ({
  physicalLocation: { artifactLocation: { uri: uriOf(path), uriBaseId: SARIF_BASE }, ...(line ? { region: { startLine: line } } : {}) }
});

/* The owner's decision; or, of one still open, that the scanned repository waives it, which nobody here accepted: by SARIF's rule such a result is not suppressed. */
function suppressions(one: Tracked): Record<string, unknown> {
  const status = statusOf(one);
  const by = one.evidence?.waived;
  if (status !== 'open' && one.disposition) return { suppressions: [{ kind: 'external', status: 'accepted', justification: `${statusLabel(status)}: ${one.disposition.reason}` }] };
  return status === 'open' && by ? { suppressions: [{ kind: 'inSource', status: 'underReview', justification: waivedSentence(by) }] } : {};
}

function result({ finding: one, facts }: Exported): Record<string, unknown> {
  const status = statusOf(one);
  return {
    ruleId: one.ruleId,
    level: SARIF_LEVELS[one.severity],
    message: { text: one.why ? `${one.title}. ${one.why}` : one.title },
    ...(one.path ? { locations: [location(one.path, one.line)] } : {}),
    ...(one.evidence && one.evidence.trace.length ? {
      codeFlows: [{
        threadFlows: [{
          locations: one.evidence.trace.map(step => ({ location: { ...location(step.path, step.line), message: { text: `${roleLabel(step.role)}: ${step.note}` } } }))
        }]
      }]
    } : {}),
    partialFingerprints: { 'nebulavisory/findingId': one.findingId },
    ...suppressions(one),
    properties: {
      severity: one.severity, verdict: one.verdict, status, asset: one.fullName, scanId: one.scanId, commit: one.commit, trend: one.trend,
      firstSeen: one.firstSeen, occurrences: one.occurrences, evidence: one.evidence?.kind ?? null, advisoryBinding: one.advisoryBinding, ...facts
    }
  };
}

/* Seen before, not by this result, and not said to be fixed by it: undetermined here (SARIF kind "open"). */
const notSeenResult = (one: Resolved): Record<string, unknown> => ({
  ruleId: one.ruleId,
  kind: 'open',
  level: 'none',
  message: { text: `${one.title}. ${resolvedSentence(one.state)} Last seen ${one.lastSeen}.` },
  ...(one.path ? { locations: [location(one.path, null)] } : {}),
  partialFingerprints: { 'nebulavisory/findingId': one.findingId },
  properties: { severity: one.severity, status: notSeenStatus(one), asset: one.fullName, firstSeen: one.firstSeen, lastSeen: one.lastSeen }
});

function rules(findings: readonly Exported[], notSeen: readonly Resolved[]): Record<string, unknown>[] {
  const out = new Map<string, Record<string, unknown>>();
  findings.forEach(({ finding: one }) => {
    if (!out.has(one.ruleId)) {
      out.set(one.ruleId, {
        id: one.ruleId, shortDescription: { text: one.title }, fullDescription: { text: one.why || one.title }, help: { text: one.fix || one.why || one.title },
        properties: { category: one.category, tags: [one.evidence?.standards?.cwe, one.evidence?.standards?.owasp].filter((tag): tag is string => Boolean(tag)) }
      });
    }
  });
  notSeen.forEach(one => { if (!out.has(one.ruleId)) out.set(one.ruleId, { id: one.ruleId, shortDescription: { text: one.title } }); });
  return [...out.values()];
}

/* What limited a run, as its tool would say it: an error for a scan with no result, a limit for each the coverage recorded. */
function notifications(one: AssessedAsset, scan: ScanRecord): Record<string, unknown>[] {
  if (scan.state !== 'succeeded') {
    const failure = failureOf({ ...one, asset: { ...one.asset, latestScan: scan } });
    return [{
      level: 'error', descriptor: { id: scan.reason },
      message: { text: failure ? failure.reasonText : stateSentence(scan.state) },
      ...(scan.failedStage ? { properties: { failedStage: scan.failedStage } } : {})
    }];
  }
  const coverage = one.asset.latestSucceeded?.coverage;
  if (!coverage) return [];
  const full = coverageComplete(coverage);
  const level = full ? 'note' : 'warning';
  const read = `read ${coverage.read} of ${coverage.eligible} eligible files`;
  const limits = coverage.limits.map(limit => ({ level, descriptor: { id: limit }, message: { text: `Coverage limit: ${limitShort(limit)} (${read}).` } }));
  if (!full && !limits.length) limits.push({ level, descriptor: { id: 'coverage_incomplete' }, message: { text: `Coverage incomplete: ${read}.` } });
  if (!coverage.waived) limits.push({ level: 'warning', descriptor: { id: 'waived_not_listed' }, message: { text: `Results may be missing: ${staleLabel('waived_not_listed')}.` } });
  return limits;
}

/*
 * Cut short: the service and the export cut the workspace's lists as a whole, so no run can tell whether its own
 * repository lost anything; each run then warns that results may be missing.
 */
const CUT_WORDS = Object.freeze({ assets: 'repositories', findings: 'findings', notSeen: 'findings no longer seen' });
function cutShort(truncated: AssessmentScope['truncated']): Record<string, unknown>[] {
  const cut = (Object.keys(CUT_WORDS) as (keyof typeof CUT_WORDS)[]).filter(key => truncated[key]);
  if (!cut.length) return [];
  const text = `The assessment holds only part of the workspace (cut short: ${cut.map(key => CUT_WORDS[key]).join(', ')}), so results may be missing from this run.`;
  return [{ level: 'warning', descriptor: { id: 'truncated' }, message: { text } }];
}

function run(one: AssessedAsset, scan: ScanRecord, truncated: AssessmentScope['truncated']): Record<string, unknown> {
  const { fullName } = one.asset;
  const succeeded = scan.state === 'succeeded';
  const notSeen = one.resolved.filter(row => row.state !== 'no_longer_found');
  return {
    tool: { driver: { name: scan.engine, version: scan.engineVersion, rules: succeeded ? rules(one.findings, notSeen) : [], properties: { ruleset: scan.ruleset, rulesetDigest: scan.rulesetDigest } } },
    automationDetails: { id: `nebulavisory/${fullName}/`, guid: scan.scanId },
    invocations: [{
      executionSuccessful: succeeded,
      ...(scan.startedAt ? { startTimeUtc: scan.startedAt } : {}),
      ...(scan.finishedAt ? { endTimeUtc: scan.finishedAt } : {}),
      toolExecutionNotifications: [...notifications(one, scan), ...cutShort(truncated)]
    }],
    /* Paths resolve against the scanned commit's tree; without a commit there is nothing to resolve them against. */
    originalUriBaseIds: { [SARIF_BASE]: { ...(scan.commit ? { uri: `https://github.com/${fullName}/blob/${encodeURIComponent(scan.commit)}/` } : {}), description: { text: fullName } } },
    versionControlProvenance: [{ repositoryUri: `https://github.com/${fullName}`, revisionId: scan.commit, branch: one.asset.defaultBranch }],
    ...(succeeded ? { results: [...one.findings.map(result), ...notSeen.map(notSeenResult)] } : {}),
    properties: {
      assetId: one.asset.assetId, asset: fullName, scanId: scan.scanId, state: scan.state, reason: scan.reason, attempts: scan.attempts,
      maxAttempts: scan.maxAttempts, assessment: one.status, stale: one.stale, staleReasons: one.staleReasons, truncated,
      head: one.asset.head, headState: headState(one.asset),
      ...(succeeded && one.asset.latestSucceeded ? { coverage: one.asset.latestSucceeded.coverage } : {})
    }
  };
}

/* The scans of a repository that ended and are assessed: its latest result, and its latest scan when that ended newer without one. */
export function assessedScans(one: AssessedAsset): readonly ScanRecord[] {
  const { latestScan: latest, latestSucceeded: result } = one.asset;
  const newer = latest && UNSUCCESSFUL.has(latest.state) && latest.scanId !== result?.scanId ? [latest] : [];
  return [...(result ? [result] : []), ...newer];
}

export function toAssessmentSarif(scope: AssessmentScope): Record<string, unknown> {
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: scope.assets.flatMap(one => assessedScans(one).map(scan => run(one, scan, scope.truncated)))
  };
}

/* A download's name: fixed words and the day, nothing a repository or a person named. */
export const exportName = (what: 'assessment' | 'findings-shown' | 'findings-all', day: string, extension: 'json' | 'csv' | 'sarif'): string =>
  `nebulavisory-${what}-${day}.${extension}`;
