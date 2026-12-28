/*
 * What the first page of a workspace says (NX-8, ADR-128): where its repositories stand, what became of that over some
 * days, and what of it to look at first. All of it comes from one answer, which the service counts at one moment under
 * the owner's scope, so no two figures here speak of different moments. No DOM here.
 *
 * Nothing is folded into a score. How grave a finding is, how sure, what was decided of it, how much was read and how
 * old that is stay apart. A figure that is not known says so and is never a nought, and one that is no longer found is
 * never called repaired: nobody here knows why it went. What each figure is counted from, and out of what, is METRICS,
 * which the page shows and docs/reference/METRIC_CONTRACTS.md gives whole.
 */
import { feedProblem, readFeed, type Feed } from '../code-security/known-model.ts';
import { filtersSearch } from '../code-security/findings-address.ts';
import { SEVERITIES, isCount, isRecord, isText, oneOf, severityLabel, verdictLabel, type Severity } from '../code-security/scan-model.ts';
import { NO_FILTERS, assetStanding, coverageComplete, instantOrNull, isCounted, isInstant, readAssessment, type AssetAssessment, type Filters } from '../code-security/standing-model.ts';
import { NO_FACETS, viewAddress } from '../activity/activity-model.ts';
import { coveragePart, coverageSplit, type CoveragePart, type RepositoryRow } from './workspace-overview.ts';

/* ---- The view, kept in the address ------------------------------------------------- */

const WEEK = 7;
const MONTH = 30;
const QUARTER = 90;
export const WINDOWS = Object.freeze([WEEK, MONTH, QUARTER] as const);
export type Days = (typeof WINDOWS)[number];
export interface View { readonly days: Days; readonly assetId: string | null }
export const NO_VIEW: View = Object.freeze({ days: MONTH, assetId: null });
/* A repository's id as the plane mints it: "5a1b2c3d-0000-4000-8000-000000000001" matches; "all" and "5A1B" do not.
   https://regex101.com/?flavor=javascript&regex=%5E%5B0-9a-f%5D%7B8%7D(%3F%3A-%5B0-9a-f%5D%7B4%7D)%7B3%7D-%5B0-9a-f%5D%7B12%7D%24&testString=5a1b2c3d-0000-4000-8000-000000000001%0Aall */
const ASSET_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/* The view an address names, `?days=7&repo=…`: what is neither is left at its default. */
export function viewOf(search: string): View {
  const params = new URLSearchParams(search);
  const [days, repo] = [params.get('days'), params.get('repo')];
  return { days: WINDOWS.find(one => String(one) === days) ?? NO_VIEW.days, assetId: repo !== null && ASSET_ID.test(repo) ? repo : null };
}
export function viewSearch({ days, assetId }: View): string {
  const params = new URLSearchParams({ ...(days === NO_VIEW.days ? {} : { days: String(days) }), ...(assetId ? { repo: assetId } : {}) });
  return params.size ? `?${params.toString()}` : '';
}
export const posturePath = ({ days, assetId }: View): string => `/api/code-security/v1/posture?days=${days}${assetId ? `&assetId=${assetId}` : ''}`;

/* ---- The answer, read strictly ------------------------------------------------------ */

export interface OpenCount {
  readonly assetId: string; readonly severity: Severity; readonly verdict: string;
  readonly open: number; readonly decided: number; readonly overdue: number; readonly soon: number; readonly undated: number;
}
export interface Day { readonly day: string; readonly results: number; readonly compared: number; readonly added: number; readonly gone: number }
const HOWS = Object.freeze(['new', 'back', 'gone'] as const);
export type How = (typeof HOWS)[number];
interface Moved { readonly severity: Severity; readonly how: How; readonly count: number }
interface Said { readonly what: string; readonly count: number }
interface AdvisoryCount { readonly severity: string | null; readonly affected: number; readonly possible: number }
/* How the repositories are followed: automatic scans on, paused, ended and why, and how fresh what is known of their branches is. */
export interface Followed { readonly active: number; readonly paused: number; readonly ended: readonly Said[]; readonly failing: number; readonly pending: number; readonly lookedAt: string | null }
/* The scans that wait or run, and those that ended in these days, with how long half of them took at the most, and 95 of 100. */
export interface Scans {
  readonly queued: number; readonly running: number; readonly succeeded: number; readonly failed: number; readonly stopped: number;
  readonly p50Seconds: number | null; readonly p95Seconds: number | null;
}
export interface Relied {
  readonly assetId: string; readonly fullName: string; readonly access: boolean; readonly asked: boolean; readonly reviewedAt: string | null; readonly uncompared: boolean; readonly truncated: boolean;
  readonly holds: number; readonly stated: number; readonly signed: number; readonly failed: number; readonly again: number; readonly unasked: number; readonly unknown: number;
}
export interface FirstFinding {
  readonly findingId: string; readonly ruleId: string; readonly severity: Severity; readonly verdict: string; readonly title: string;
  readonly path: string | null; readonly line: number | null; readonly assetId: string; readonly fullName: string; readonly firstSeen: string;
}
export interface Posture {
  readonly asOf: string;
  readonly days: Days;
  /* The first of the days, a day of UTC as all of them are. */
  readonly from: string;
  readonly assetId: string | null;
  readonly assets: readonly AssetAssessment[];
  readonly assetsTruncated: boolean;
  readonly open: readonly OpenCount[];
  readonly changes: {
    readonly days: readonly Day[]; readonly first: number; readonly notCompared: number; readonly moved: readonly Moved[]; readonly movedTruncated: boolean; readonly decided: readonly Said[];
    readonly leftOut: number;
  };
  readonly followed: Followed;
  /* Whether this service looks at what is followed at all: where it does not, none of it is scanned without being asked. */
  readonly looks: boolean;
  readonly scans: Scans;
  readonly advisories: { readonly feed: Feed | null; readonly open: readonly AdvisoryCount[]; readonly begun: number; readonly ended: readonly Said[] };
  readonly assurance: readonly Relied[];
  readonly assuranceTruncated: boolean;
  readonly first: readonly FirstFinding[];
}

const CONTRACT = 'nv.posture/1';
const areCounts = (one: Record<string, unknown>, ...names: readonly string[]): boolean => names.every(name => isCount(one[name]));
const areBools = (one: Record<string, unknown>, ...names: readonly string[]): boolean => names.every(name => typeof one[name] === 'boolean');
/* Whether of two counts the first is a part of the second. */
const isWithin = (part: unknown, whole: unknown): boolean => Number(part) <= Number(whole);
const isDay = (value: unknown): value is string => isInstant(`${String(value)}T00:00:00Z`);
/* Every one of a list, or null: a list with one that cannot be read is no answer. */
function every<T>(list: unknown, read: (one: unknown) => T | null): readonly T[] | null {
  if (!Array.isArray(list)) return null;
  const all = list.map(read);
  return all.every((one): one is T & {} => one !== null) ? all : null;
}
/* What a row is, once its fields are known to be of their kinds: the plane writes no others. */
const row = <T,>(one: unknown, holds: (fields: Record<string, unknown>) => boolean): T | null => (isRecord(one) && holds(one) ? one as T : null);
const readOpen = (one: unknown): OpenCount | null => row(one, all => isText(all.assetId) && oneOf(SEVERITIES, all.severity) && isText(all.verdict)
  && areCounts(all, 'open', 'decided', 'overdue', 'soon', 'undated'));
const readDay = (one: unknown): Day | null => row(one, all => isDay(all.day) && areCounts(all, 'results', 'compared', 'added', 'gone') && isWithin(all.compared, all.results));
const readMoved = (one: unknown): Moved | null => row(one, all => oneOf(SEVERITIES, all.severity) && oneOf(HOWS, all.how) && isCount(all.count));
const readSaid = (one: unknown): Said | null => row(one, all => isText(all.what) && isCount(all.count));
const readCount = (one: unknown): AdvisoryCount | null => row(one, all => (all.severity === null || isText(all.severity)) && areCounts(all, 'affected', 'possible'));
const readRelied = (one: unknown): Relied | null => row(one, all => isText(all.assetId) && isText(all.fullName) && areBools(all, 'access', 'asked', 'uncompared', 'truncated')
  && instantOrNull(all.reviewedAt) && areCounts(all, 'holds', 'stated', 'signed', 'failed', 'again', 'unasked', 'unknown') && isWithin(Number(all.stated) + Number(all.signed), all.holds));
const readFollowed = (one: unknown): Followed | null => row(one, all => areCounts(all, 'active', 'paused', 'failing', 'pending') && every(all.ended, readSaid) !== null
  && instantOrNull(all.lookedAt));
const readScans = (one: unknown): Scans | null => row(one, all => areCounts(all, 'queued', 'running', 'succeeded', 'failed', 'stopped')
  && [all.p50Seconds, all.p95Seconds].every(seconds => seconds === null || isCount(seconds)));
const readFirst = (one: unknown): FirstFinding | null => row(one, all => [all.findingId, all.ruleId, all.verdict, all.title, all.assetId, all.fullName].every(isText)
  && isInstant(all.firstSeen) && oneOf(SEVERITIES, all.severity) && (all.path === null || isText(all.path)) && (all.line === null || isCount(all.line)));

export function readPosture(body: unknown): Posture | null {
  if (!isRecord(body) || body.contract !== CONTRACT || !isInstant(body.asOf) || !isDay(body.from) || !isRecord(body.changes) || !isRecord(body.advisories)) return null;
  if (body.assetId !== null && !isText(body.assetId)) return null;
  const { changes, advisories } = body;
  const [followed, scans] = [readFollowed(body.followed), readScans(body.scans)];
  const days = WINDOWS.find(one => one === body.days);
  const [assets, open, assurance, first] = [every(body.assets, readAssessment), every(body.open, readOpen), every(body.assurance, readRelied), every(body.first, readFirst)];
  const [byDay, moved, decided] = [every(changes.days, readDay), every(changes.moved, readMoved), every(changes.decided, readSaid)];
  const [feed, named, ended] = [readFeed(advisories.feed), every(advisories.open, readCount), every(advisories.ended, readSaid)];
  if (!days || !assets || !open || !assurance || !first || !byDay || !moved || !decided || !followed || !scans || feed === undefined || !named || !ended) return null;
  if (!isCount(changes.first) || !isCount(changes.notCompared) || !isCount(changes.leftOut) || !isCount(advisories.begun)) return null;
  if (typeof body.assetsTruncated !== 'boolean' || typeof body.assuranceTruncated !== 'boolean' || typeof changes.movedTruncated !== 'boolean' || typeof body.looks !== 'boolean') return null;
  return {
    asOf: body.asOf, days, from: body.from, assetId: body.assetId, assets, assetsTruncated: body.assetsTruncated, open,
    changes: { days: byDay, first: changes.first, notCompared: changes.notCompared, moved, movedTruncated: changes.movedTruncated, decided, leftOut: changes.leftOut },
    followed, looks: body.looks, scans, advisories: { feed, open: named, begun: advisories.begun, ended }, assurance, assuranceTruncated: body.assuranceTruncated, first
  };
}
/* Whether an answer is of what the view asks for: one that is not is of the view before, and is shown as such until the next comes. */
export const isOf = ({ days, assetId }: Posture, view: View): boolean => days === view.days && assetId === view.assetId;

/* ---- Where each repository stands ----------------------------------------------------- */

const total = (counts: readonly number[]): number => counts.reduce((sum, one) => sum + one, 0);
const bySeverity = (of: (severity: Severity) => number): Readonly<Record<Severity, number>> => ({ critical: of('critical'), serious: of('serious'), warning: of('warning') });
export const CONFIRMED = 'confirmed';

/* A repository's row, as the tables and the coverage bar have it, and how much of what is open there is past due. */
export interface PostureRow extends RepositoryRow { readonly overdue: number; readonly relied: Relied | null }
/* The gravest first, and then by name. One with no result has no counts, and is not said to have none open. */
export function postureRows({ assets, open, assurance }: Posture, now: Date): readonly PostureRow[] {
  return assets.filter(isCounted).map((asset): PostureRow => {
    const { status, staleReasons } = assetStanding(asset, now);
    const own = open.filter(one => one.assetId === asset.assetId);
    const counts = bySeverity(severity => total(own.filter(one => one.severity === severity).map(one => one.open)));
    const result = asset.latestSucceeded;
    return {
      assetId: asset.assetId, fullName: asset.fullName, status, stale: staleReasons, latest: asset.latestScan, result, complete: Boolean(result && coverageComplete(result.coverage)),
      open: result ? counts : null, openTotal: total(Object.values(counts)), known: asset.known, overdue: total(own.map(one => one.overdue)),
      relied: assurance.find(one => one.assetId === asset.assetId) ?? null
    };
  }).sort((a, b) => SEVERITIES.map(severity => (b.open?.[severity] ?? 0) - (a.open?.[severity] ?? 0)).find(Boolean) ?? a.fullName.localeCompare(b.fullName));
}

/* ---- The figures ------------------------------------------------------------------------ */

export interface OpenFigures {
  readonly bySeverity: Readonly<Record<Severity, number>>; readonly confirmedBySeverity: Readonly<Record<Severity, number>>;
  readonly open: number; readonly confirmed: number; readonly decided: number; readonly overdue: number; readonly soon: number; readonly undated: number;
}
export function openFigures({ open }: Posture): OpenFigures {
  const sum = (of: keyof Pick<OpenCount, 'open' | 'decided' | 'overdue' | 'soon' | 'undated'>, is: (one: OpenCount) => boolean = () => true): number => total(open.filter(is).map(one => one[of]));
  return {
    bySeverity: bySeverity(severity => sum('open', one => one.severity === severity)),
    confirmedBySeverity: bySeverity(severity => sum('open', one => one.severity === severity && one.verdict === CONFIRMED)),
    open: sum('open'), confirmed: sum('open', one => one.verdict === CONFIRMED), decided: sum('decided'), overdue: sum('overdue'), soon: sum('soon'), undated: sum('undated')
  };
}

export interface CoverageFigures extends Readonly<Record<CoveragePart, number>> {
  readonly selected: number; readonly withResult: number;
  /* Whose shown result may not be of now, whatever part they are in. */
  readonly stale: number;
  readonly notCounted: number;
}
export function coverageFigures({ assets }: Posture, rows: readonly RepositoryRow[]): CoverageFigures {
  return {
    ...coverageSplit(rows), selected: rows.length, withResult: rows.filter(one => one.result).length, stale: rows.filter(one => one.result && one.stale.length).length,
    notCounted: assets.length - rows.length
  };
}

export interface ChangeFigures {
  readonly new: Readonly<Record<Severity, number>>; readonly back: number; readonly gone: number; readonly added: number;
  readonly accepted: number; readonly falsePositive: number; readonly reopened: number;
  readonly results: number; readonly compared: number; readonly first: number; readonly notCompared: number; readonly leftOut: number;
  /* Whether the kinds and severities are of the latest results alone, so each is at least what is said. */
  readonly atLeast: boolean;
}
export function changeFigures({ changes }: Posture): ChangeFigures {
  const count = (how: How, severity?: Severity): number => total(changes.moved.filter(one => one.how === how && (!severity || one.severity === severity)).map(one => one.count));
  const said = (what: string): number => total(changes.decided.filter(one => one.what === what).map(one => one.count));
  return {
    new: bySeverity(severity => count('new', severity)), back: count('back'), gone: total(changes.days.map(one => one.gone)), added: total(changes.days.map(one => one.added)),
    accepted: said('accepted_risk'), falsePositive: said('false_positive'), reopened: said('open'),
    results: total(changes.days.map(one => one.results)), compared: total(changes.days.map(one => one.compared)), first: changes.first, notCompared: changes.notCompared,
    leftOut: changes.leftOut, atLeast: changes.movedTruncated
  };
}
/* What the changes do not tell, in a sentence: a day without a comparison is no day without a change, and those that are counted now were not all there on each day. */
export function changeSentence(figures: ChangeFigures): string {
  const without = figures.leftOut ? ` ${figures.leftOut} ${figures.leftOut === 1 ? 'repository' : 'repositories'} with results in these days ${figures.leftOut === 1 ? 'is' : 'are'} no longer selected or listed, and in no figure here.` : '';
  if (!figures.results) return `No scan finished with a result in these days, so nothing is known to have changed or not.${without}`;
  const left = [
    figures.first ? `${figures.first} ${figures.first === 1 ? 'was a first result, with' : 'were first results, with'} nothing to compare to` : '',
    figures.notCompared ? `${figures.notCompared} could not be compared, since one of the two read a part, ran other rules, asked other sources or got no whole answer from one, named credentials by another key, or is from before changes were kept` : ''
  ].filter(Boolean);
  const compared = `${figures.compared} of ${figures.results} ${figures.results === 1 ? 'result was' : 'results were'} compared with the one before`;
  return `${compared}${left.length ? `; ${left.join('; ')}` : ''}. No longer found is not the same as repaired.${without}`;
}

const DAY_MS = 86_400_000;
const DAY_LENGTH = 'YYYY-MM-DD'.length;
/* `none`: no result that day. `uncompared`: one, and nothing to say of what it changed; `part`: some were compared and some were not. */
export interface Bar extends Day {
  readonly state: 'none' | 'uncompared' | 'part' | 'compared';
  /* What stands on the line of a day without a bar: that every result was compared and changed nothing, or that this is not known. */
  readonly mark: 'still' | 'uncompared' | null;
}
function stateOf({ results, compared }: Day): Bar['state'] {
  if (!compared) return 'uncompared';
  return compared === results ? 'compared' : 'part';
}
/* Every day there is, also those without a result, the earliest first. */
export function dayBars({ from, days, changes }: Posture): readonly Bar[] {
  const start = Date.parse(`${from}T00:00:00Z`);
  const told = new Map(changes.days.map(one => [one.day, one]));
  return Array.from({ length: days }, (_, at): Bar => {
    const day = new Date(start + at * DAY_MS).toISOString().slice(0, DAY_LENGTH);
    const one = told.get(day);
    if (!one) return { day, results: 0, compared: 0, added: 0, gone: 0, state: 'none', mark: null };
    const state = stateOf(one);
    if (one.added || one.gone) return { ...one, state, mark: null };
    return { ...one, state, mark: state === 'compared' ? 'still' : 'uncompared' };
  });
}

export interface AdvisoryFigures {
  readonly affected: number; readonly possible: number;
  /* Of those affected, how many their database rates critical or high. */
  readonly grave: number;
  readonly begun: number; readonly ended: number;
  /* Repositories with a result, those of them that were ever compared with a feed, those compared as they and the feed are now, and those of which not every package was. */
  readonly of: number; readonly compared: number; readonly current: number; readonly partly: number;
  /* Whether there is a figure to give: a package that is known to have been compared, or one that is named all the same. None named of none compared is no nought. */
  readonly isKnown: boolean;
  /* Whether more names one of them than was kept, so that each figure is at least what it says. */
  readonly atLeast: boolean;
}
const GRAVE: ReadonlySet<string | null> = new Set(['critical', 'high']);
export function advisoryFigures({ advisories }: Posture, rows: readonly RepositoryRow[]): AdvisoryFigures {
  const known = rows.filter(one => one.result).map(one => one.known);
  const current = known.filter(one => one?.current);
  /* While the feed is read, what was compared with the one before says nothing of what this one covers. */
  const byThis = advisories.feed?.lookedAt ? current : known;
  return {
    affected: total(advisories.open.map(one => one.affected)), possible: total(advisories.open.map(one => one.possible)),
    grave: total(advisories.open.filter(one => GRAVE.has(one.severity)).map(one => one.affected)),
    begun: advisories.begun, ended: total(advisories.ended.map(one => one.count)), of: known.length, compared: known.filter(Boolean).length, current: current.length,
    partly: byThis.filter(one => one && one.compared !== 'all').length, isKnown: advisories.open.length > 0 || known.some(one => one && one.compared !== 'none'), atLeast: known.some(one => one?.all === false)
  };
}
/* What is known of advisories, and why no more is: the gravest reason first. While nobody reads the feed, no repository is known to be compared with it as it is now, and that is one reason, not one for each. */
export function feedSentence({ advisories: { feed } }: Posture, { compared, current, partly, of }: AdvisoryFigures, when: (at: string) => string): string {
  /* That a later file was not taken, and why, is said wherever something is said by the feed. */
  const problem = feed && feedProblem(feed);
  if (!feed?.takenAt) return `This deployment has taken no feed of advisories, so nothing is known here of the packages in use. That is not a clean result.${problem ? ` ${problem}` : ''}`;
  /* Its date is of what these repositories were compared with, and there is none where that was nothing. */
  const dated = feed.asOf ? `By the feed, as of ${when(feed.asOf)}` : `By the feed taken here ${when(feed.takenAt)}`;
  if (!of) return `${dated}. No repository has a result yet, so none is compared with it.${problem ? ` ${problem}` : ''}`;
  const [waiting, never] = [of - current, of - compared];
  const each = (count: number): string => `${count} of ${of} ${of === 1 ? 'repository' : 'repositories'}`;
  const old = `${feed.old ? ' It is more than a week old, so what came since is not known.' : ''}${problem ? ` ${problem}` : ''}`;
  /* What it is silent of: whatever it does not hold, or, where it says what it covers and that was asked, what of these repositories was left out: by the feed, or by the inventory. */
  const covers = partly ? ` Not every package of ${each(partly)} was compared with it: of those nothing is said but what an earlier feed stated.` : ' It covers every package that was compared with it.';
  const silent = feed.source === null || !(feed.lookedAt ? current : compared) ? ' A feed says nothing of what it does not hold.' : covers;
  if (!feed.lookedAt) return `${dated}.${old} Nothing reads the feed any more, so what comes next will not be heard.${never ? ` ${each(never)} ${never === 1 ? 'was' : 'were'} never compared with one.` : ''}${silent}`;
  const waits = waiting ? ` ${each(waiting)} ${waiting === 1 ? 'has' : 'have'} yet to be compared with it as of the latest scan.` : '';
  return `${dated}.${old}${waits}${silent}`;
}

/* What is heard of the repositories without anybody asking, out of those selected: automatic scans on, paused, ended against the owner's will, or never on. */
export interface FollowedFigures { readonly active: number; readonly paused: number; readonly lost: number; readonly off: number; readonly of: number; readonly failing: number; readonly pending: number }
export function followedFigures({ followed: { active, paused, ended, failing, pending } }: Posture, rows: readonly RepositoryRow[]): FollowedFigures {
  const lost = total(ended.filter(one => one.what !== 'owner').map(one => one.count));
  return { active, paused, lost, off: rows.length - active - paused - lost, of: rows.length, failing, pending };
}
export function followedSentence({ looks, followed: { lookedAt } }: Posture, { active, failing, pending }: FollowedFigures, when: (at: string) => string): string {
  if (!active) return 'No repository is followed automatically, so what is pushed is not scanned until somebody asks.';
  if (!looks) return 'This service makes no automatic scans at present, so what is pushed is not scanned until somebody asks.';
  const looked = lookedAt ? `Each was last asked about at ${when(lookedAt)} or later.` : 'At least one of them has not been asked about yet.';
  const failed = failing ? ` ${failing} could not be asked about the last time, so a push to it may not be known here.` : '';
  return `${looked}${failed}${pending ? ` ${pending} ${pending === 1 ? 'push waits' : 'pushes wait'} to be looked at.` : ''}`;
}

/*
 * Whether something is about to be known that nothing will tell of: what comes to the same as before is recorded nowhere.
 * Earlier results are asked about again after a change, and packages are compared with a feed that is still read.
 */
export function isAwaiting({ advisories: { feed }, assurance }: Posture, rows: readonly RepositoryRow[]): boolean {
  const isRead = Boolean(feed?.takenAt && feed.lookedAt);
  return assurance.some(one => !one.asked || one.unasked > 0 || (isRead && one.uncompared && one.access)) || (isRead && rows.some(one => one.result && !one.known?.current));
}

export interface AssuranceFigures {
  /* Of those that hold, how many a record only states, and how many somebody signed whose signature counts. */
  readonly all: number; readonly holds: number; readonly stated: number; readonly signed: number; readonly failed: number; readonly again: number;
  /* Those not known to stand or not, and of these the ones that are being asked about. */
  readonly open: number; readonly unasked: number;
  /* How many repositories are told of, and whether there are more: each figure is then at least what it says. */
  readonly repositories: number; readonly atLeast: boolean;
}
export function assuranceFigures({ assurance, assuranceTruncated }: Posture): AssuranceFigures {
  const sum = (of: keyof Pick<Relied, 'holds' | 'stated' | 'signed' | 'failed' | 'again' | 'unasked' | 'unknown'>): number => total(assurance.map(one => one[of]));
  const [holds, failed, again, open] = [sum('holds'), sum('failed'), sum('again'), sum('unasked') + sum('unknown')];
  return { all: holds + failed + again + open, holds, stated: sum('stated'), signed: sum('signed'), failed, again, unasked: sum('unasked'), open, repositories: assurance.length, atLeast: assuranceTruncated };
}

/* ---- What to look at first ---------------------------------------------------------------- */

const FINDINGS = '/workspace/findings';
const CODE = '/workspace/security/code';
/* The findings a figure counts, where a reader sees them: the page's filters, with the repository the figures are of. */
export const findingsLink = (view: View, narrowed: Partial<Filters>): string =>
  `${FINDINGS}${filtersSearch({ ...NO_FILTERS, ...narrowed, ...(view.assetId ? { assetId: view.assetId } : {}) }, null)}`;
const inRepository = (page: string, view: View): string => `${page}${view.assetId ? `?repo=${view.assetId}` : ''}`;
export const dependenciesLink = (view: View): string => inRepository(`${CODE}/dependencies`, view);
export const assuranceLink = (view: View): string => inRepository(`${CODE}/assurance`, view);
/* Code review shows one repository at a time, and names it by another word. */
export const reviewLink = ({ assetId }: View): string => `${CODE}${assetId ? `?asset=${assetId}` : ''}`;
export const scanLink = (assetId: string, scanId: string): string => `${CODE}?asset=${assetId}&scan=${scanId}`;
export const activityLink = ({ assetId }: View, stage: string | null = null): string => `/workspace/activity${viewAddress({ facets: { ...NO_FACETS, assetId, stage }, scanId: null, everything: false })}`;

export interface LookItem {
  readonly id: string;
  readonly title: string;
  /* Why it stands where it does. */
  readonly why: string;
  readonly severity: Severity | null;
  readonly to: string;
}
export const MOST_LOOKS = 8;
const placeOf = ({ fullName, path, line }: FirstFinding): string => `${fullName}${path ? `, ${path}${line ? `:${line}` : ''}` : ''}`;
function findingItem(one: FirstFinding, posture: Posture, when: (at: string) => string): LookItem {
  const days = posture.assets.find(asset => asset.assetId === one.assetId)?.latestSucceeded?.coverage.sla?.[one.severity];
  const isPast = days !== undefined && Date.parse(one.firstSeen) + days * DAY_MS < Date.parse(posture.asOf);
  const id = `${one.assetId}/${one.findingId}`;
  /* Among its own repository's findings: those of a whole workspace may be more than one answer lists. */
  return {
    id, title: one.title, severity: one.severity, to: `${FINDINGS}${filtersSearch({ ...NO_FILTERS, assetId: one.assetId }, id)}`,
    why: `${severityLabel(one.severity)}, ${verdictLabel(one.verdict).toLowerCase()}${isPast ? ', past due' : ''}. First found ${when(one.firstSeen)} in ${placeOf(one)}.`
  };
}
const many = (count: number, one: string, more: string): string => `${count} ${count === 1 ? one : more}`;
/*
 * What asks for a person, in an order that is always the same: critical findings that are confirmed; then what keeps the
 * figures from being of now; then what others say of what is in use, and earlier results that no longer stand; then
 * whatever else is open, the gravest first.
 */
export function lookFirst(posture: Posture, view: View, rows: readonly PostureRow[], when: (at: string) => string): readonly LookItem[] {
  const [{ grave, affected, atLeast: isMoreNamed }, { failed, again, atLeast: isMoreRelied }, { lost, failing }] = [advisoryFigures(posture, rows), assuranceFigures(posture), followedFigures(posture, rows)];
  const lapsed = rows.filter(one => one.stale.includes('authority_lapsed')).length;
  const inPart = (part: CoveragePart): readonly PostureRow[] => rows.filter(one => coveragePart(one) === part);
  const [unsuccessful, never] = [inPart('unsuccessful'), inPart('never')];
  const named = rows.filter(one => one.known?.affected);
  /* A repository is told of by how many name it, however grave each is: in how many the grave ones are is known only where all of them are. */
  const isSpread = named.length > 1 && grave === affected;
  const doubtful = rows.filter(one => one.relied && one.relied.failed + one.relied.again > 0);
  /* The view, or the one repository it is about: a page that shows some of them then shows that one. */
  const of = (about: readonly PostureRow[]): View => (about.length === 1 && about[0] ? { ...view, assetId: about[0].assetId } : view);
  const isSure = (one: FirstFinding): boolean => one.severity === 'critical' && one.verdict === CONFIRMED;
  const items = (is: (one: FirstFinding) => boolean): readonly LookItem[] => posture.first.filter(is).map(one => findingItem(one, posture, when));
  const group = (count: number, id: string, to: string, title: string, why: string): readonly LookItem[] => (count ? [{ id, to, title, why, severity: null }] : []);
  const least = (isMore: boolean, title: string): string => (isMore ? `At least ${title}` : title);
  return [
    ...items(isSure),
    ...group(lapsed, 'access', '/workspace/management/integrations', `${many(lapsed, 'repository', 'repositories')} cannot be read any more`, 'Its access lapsed or was suspended. What is shown of it grows old.'),
    ...group(unsuccessful.length, 'unsuccessful', of(unsuccessful).assetId ? reviewLink(of(unsuccessful)) : `${CODE}/scans`,
      `The last scan of ${many(unsuccessful.length, 'repository', 'repositories')} did not finish`, 'What it would have found is not known. Earlier results are kept.'),
    ...group(lost, 'followed', view.assetId ? reviewLink(view) : activityLink(view, 'watch'), `${many(lost, 'repository is', 'repositories are')} not followed any more`,
      'Its automatic scans ended without its owner turning them off.'),
    ...group(posture.looks ? failing : 0, 'unanswered', reviewLink(view), `${many(failing, 'repository', 'repositories')} could not be asked about the last time`,
      'It is still followed and is asked about again. Until then a push to it may not be known here.'),
    ...group(grave, 'advisories', dependenciesLink(of(named)),
      least(isMoreNamed, `${many(grave, 'advisory', 'advisories')} rated critical or high ${grave === 1 ? 'names' : 'name'} a package in use${isSpread ? `, in ${named.length} repositories` : ''}`),
      'By version. Whether the fault can be reached is not said.'),
    ...group(failed + again, 'assurance', assuranceLink(of(doubtful)), least(isMoreRelied, `${many(failed + again, 'earlier result', 'earlier results')} cannot be relied on`),
      'A check failed, or something it rests on has changed since.'),
    ...items(one => !isSure(one)),
    ...group(never.length, 'never', reviewLink(of(never)), `${many(never.length, 'selected repository was', 'selected repositories were')} never scanned`, 'Nothing is known of it, which is not a clean result.')
  ].slice(0, MOST_LOOKS);
}

/* ---- What each figure is ------------------------------------------------------------------- */

export interface Metric { readonly name: string; readonly counts: string; readonly outOf: string; readonly when: string; readonly not: string }
/* As a reader needs it, beside the figures; docs/reference/METRIC_CONTRACTS.md says where each comes from. */
export const METRICS: readonly Metric[] = Object.freeze([
  { name: 'Open findings', counts: 'Findings of each repository\'s latest result with no decision that still holds them aside.', outOf: 'All findings of those results.', when: 'As of the moment above, whatever days are chosen.', not: 'How likely a finding is to be used. Severity says how grave it would be, confirmed says how sure the engine is.' },
  { name: 'Past due', counts: 'Open findings first seen longer ago than their repository gives to act on their severity.', outOf: 'Open findings whose repository names its days.', when: 'As of the moment above.', not: 'Anything of a finding whose days are not known. Those are counted apart.' },
  { name: 'Read in full', counts: 'Selected repositories whose latest scan read every eligible file.', outOf: 'Repositories that are selected and still listed.', when: 'At the latest scan of each. One that is over 30 days old, or older than its branch, is counted as not current.', not: 'Files that no rule reads, and what a repository does not hold.' },
  { name: 'New, back and no longer found', counts: 'Findings that one result has and the one before had not, or the other way round. One that comes and goes is counted each time.', outOf: 'Results in these days that can be compared with the one before: both read everything, under the same rules, with credentials named by the same key and the same sources, each of which answered in full.', when: 'In the days chosen, by the day in UTC on which the result was finished.', not: 'Why a finding went. A renamed file or a changed line gives a finding another name.' },
  { name: 'Followed automatically', counts: 'Repositories whose owner turned automatic scans on, while that approval stands and is not paused.', outOf: 'Repositories that are selected and still listed.', when: 'As of the moment above; when each was last asked about is said beside it.', not: 'That a branch has not moved since it was last asked about.' },
  { name: 'Scan time', counts: 'How long scans took from when they were asked for to their result: half of them at the most so long, and 95 of 100.', outOf: 'Scans that finished with a result in the days chosen, with how many there were.', when: 'In the days chosen.', not: 'Scans that failed or were stopped, which are counted beside it.' },
  { name: 'Known advisories', counts: 'Advisories of this deployment\'s feed that name a version in use, each once, however many repositories it names. What an earlier feed stated counts until it is taken back.', outOf: 'Packages listed by each repository\'s latest scan that the feed covers, and those of which an earlier feed stated an advisory.', when: 'By the date of what the feed was made from for these repositories, and each repository\'s latest scan.', not: 'Whether the fault can be reached, and anything that the feed does not hold.' },
  { name: 'Results that stand', counts: 'The newest result of each check that passed, with nothing it rests on known to have changed.', outOf: 'The newest result of every check.', when: 'As it was last decided. What was not asked about since something changed is counted as not known.', not: 'That a result of a record was checked here, whether somebody signed it or it is only stated.' }
]);
