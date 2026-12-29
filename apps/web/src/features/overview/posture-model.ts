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
import type { Standing } from '../code-security/assurance-model.ts';
import { feedProblem, isTold, readFeed, type Compared, type Feed } from '../code-security/known-model.ts';
import { filtersSearch } from '../code-security/findings-address.ts';
import { SEVERITIES, isCount, isRecord, isText, oneOf, severityLabel, verdictLabel, type Severity } from '../code-security/scan-model.ts';
import { NO_FILTERS, assetStanding, coverageComplete, instantOrNull, isCounted, isInstant, readAssessment, type AssetAssessment, type Filters } from '../code-security/standing-model.ts';
import { NO_FACETS, isDay, reasonLabel, viewAddress, type Dates } from '../activity/activity-model.ts';
import { coveragePart, type CoveragePart, type RepositoryRow } from './workspace-overview.ts';

/* ---- The view, kept in the address ------------------------------------------------- */

export const DAY_MS = 86_400_000;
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
export const HOWS = Object.freeze(['new', 'back', 'gone'] as const);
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
  /* Of those that hold, how many a record only states, and how many somebody signed whose signature counts: none is both. */
  readonly holds: number; readonly stated: number; readonly signed: number; readonly failed: number; readonly again: number; readonly unasked: number; readonly unknown: number;
}
/* Each counted repository in one part, by its latest scan; those with a result that is of now or not; the files of those results, and how old each result is. */
export interface Coverage {
  readonly repositories: number; readonly complete: number; readonly partial: number; readonly unsuccessful: number; readonly running: number; readonly never: number;
  readonly current: number; readonly notCurrent: number;
  readonly files: { readonly eligible: number; readonly read: number; readonly unsupported: number; readonly oversize: number; readonly unreadable: number; readonly of: number };
  readonly ages: readonly { readonly upToDays: number | null; readonly count: number }[];
}
/* How many of the results list their packages, how many of those lists are whole, and how many packages they name and keep. */
export interface Inventory { readonly of: number; readonly whole: number; readonly packages: number; readonly kept: number }
/* The versions that an advisory names now, each once for a repository. */
export interface Components { readonly affected: number; readonly possible: number; readonly direct: number; readonly fixable: number; readonly dev: number }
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
  /* Told since NX-9; null from a service of before. */
  readonly coverage: Coverage | null;
  readonly inventory: Inventory | null;
  readonly components: Components | null;
}

const CONTRACT = 'nv.posture/1';
export const areCounts = (one: Record<string, unknown>, ...names: readonly string[]): boolean => names.every(name => isCount(one[name]));
const areBools = (one: Record<string, unknown>, ...names: readonly string[]): boolean => names.every(name => typeof one[name] === 'boolean');
/* Whether of two counts the first is a part of the second. */
export const isWithin = (part: unknown, whole: unknown): boolean => Number(part) <= Number(whole);
/* Every one of a list, or null: a list with one that cannot be read is no answer. */
export function every<T>(list: unknown, read: (one: unknown) => T | null): readonly T[] | null {
  if (!Array.isArray(list)) return null;
  const all = list.map(read);
  return all.every((one): one is T & {} => one !== null) ? all : null;
}
/* What a row is, once its fields are known to be of their kinds: the plane writes no others. */
export const row = <T,>(one: unknown, holds: (fields: Record<string, unknown>) => boolean): T | null => (isRecord(one) && holds(one) ? one as T : null);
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
const readAge = (one: unknown): Coverage['ages'][number] | null => row(one, all => (all.upToDays === null || isCount(all.upToDays)) && isCount(all.count));
/* Its parts are all the repositories, each in one of them, or it is no answer. */
const readCoverage = (one: unknown): Coverage | null => row(one, all => areCounts(all, 'repositories', 'complete', 'partial', 'unsuccessful', 'running', 'never', 'current', 'notCurrent') && every(all.ages, readAge) !== null
  && isRecord(all.files) && areCounts(all.files, 'eligible', 'read', 'unsupported', 'oversize', 'unreadable', 'of') && isWithin(all.files.read, all.files.eligible)
  && total([all.complete, all.partial, all.unsuccessful, all.running, all.never].map(Number)) === all.repositories);
const readInventory = (one: unknown): Inventory | null => row(one, all => areCounts(all, 'of', 'whole', 'packages', 'kept') && isWithin(all.whole, all.of) && isWithin(all.kept, all.packages));
const readComponents = (one: unknown): Components | null => row(one, all => areCounts(all, 'affected', 'possible', 'direct', 'fixable', 'dev'));
/* What a service of before does not say is null; what is said and cannot be read is undefined, which refuses the answer. */
const added = <T,>(one: unknown, read: (value: unknown) => T | null): T | null | undefined => (one === undefined ? null : read(one) ?? undefined);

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
  const [coverage, inventory, components] = [added(body.coverage, readCoverage), added(body.inventory, readInventory), added(body.components, readComponents)];
  if (coverage === undefined || inventory === undefined || components === undefined) return null;
  return {
    asOf: body.asOf, days, from: body.from, assetId: body.assetId, assets, assetsTruncated: body.assetsTruncated, open,
    changes: { days: byDay, first: changes.first, notCompared: changes.notCompared, moved, movedTruncated: changes.movedTruncated, decided, leftOut: changes.leftOut },
    followed, looks: body.looks, scans, advisories: { feed, open: named, begun: advisories.begun, ended }, assurance, assuranceTruncated: body.assuranceTruncated, first, coverage, inventory, components
  };
}

/* ---- Where each repository stands ----------------------------------------------------- */

const total = (counts: readonly number[]): number => counts.reduce((sum, one) => sum + one, 0);
const bySeverity = (of: (severity: Severity) => number): Readonly<Record<Severity, number>> => ({ critical: of('critical'), serious: of('serious'), warning: of('warning') });
export const CONFIRMED = 'confirmed';

/* A count of open findings by their day to act: null where some are open and the day of none of them is known, which is no nought. */
const byDay = (count: number, open: number, undated: number): number | null => (open && undated === open ? null : count);

/* A repository's row, as the tables and the coverage bar have it, how much of what is open there is past due, and of how much of it no day is known. */
export interface PostureRow extends RepositoryRow { readonly overdue: number | null; readonly undated: number; readonly relied: Relied | null }
/* The gravest first, and then by name. One with no result has no counts, and is not said to have none open. */
export function postureRows({ assets, open, assurance }: Posture, now: Date): readonly PostureRow[] {
  return assets.filter(isCounted).map((asset): PostureRow => {
    const { status, staleReasons } = assetStanding(asset, now);
    const own = open.filter(one => one.assetId === asset.assetId);
    const counts = bySeverity(severity => total(own.filter(one => one.severity === severity).map(one => one.open)));
    const result = asset.latestSucceeded;
    const [openTotal, undated] = [total(Object.values(counts)), total(own.map(one => one.undated))];
    return {
      assetId: asset.assetId, fullName: asset.fullName, status, stale: staleReasons, latest: asset.latestScan, result, complete: Boolean(result && coverageComplete(result.coverage)),
      open: result ? counts : null, openTotal, known: asset.known, overdue: byDay(total(own.map(one => one.overdue)), openTotal, undated), undated,
      relied: assurance.find(one => one.assetId === asset.assetId) ?? null
    };
  }).sort((a, b) => SEVERITIES.map(severity => (b.open?.[severity] ?? 0) - (a.open?.[severity] ?? 0)).find(Boolean) ?? a.fullName.localeCompare(b.fullName));
}

/* ---- The figures ------------------------------------------------------------------------ */

export interface OpenFigures {
  readonly bySeverity: Readonly<Record<Severity, number>>; readonly confirmedBySeverity: Readonly<Record<Severity, number>>;
  readonly open: number; readonly confirmed: number; readonly decided: number;
  /* Null where no day to act is known of any that is open; `undated` are those of which none is. */
  readonly overdue: number | null; readonly soon: number | null; readonly undated: number;
}
export function openFigures({ open }: Posture): OpenFigures {
  const sum = (of: keyof Pick<OpenCount, 'open' | 'decided' | 'overdue' | 'soon' | 'undated'>, is: (one: OpenCount) => boolean = () => true): number => total(open.filter(is).map(one => one[of]));
  const due = (of: 'overdue' | 'soon'): number | null => byDay(sum(of), sum('open'), sum('undated'));
  return {
    bySeverity: bySeverity(severity => sum('open', one => one.severity === severity)),
    confirmedBySeverity: bySeverity(severity => sum('open', one => one.severity === severity && one.verdict === CONFIRMED)),
    open: sum('open'), confirmed: sum('open', one => one.verdict === CONFIRMED), decided: sum('decided'), overdue: due('overdue'), soon: due('soon'), undated: sum('undated')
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
/*
 * What the changes do not tell, in a sentence: a day without a comparison is no day without a change, and those that are counted now were not all there on each day.
 * `isCut` where not every result was looked at: that there is none among those that were does not say that no scan finished.
 */
export function changeSentence(figures: Pick<ChangeFigures, 'results' | 'compared' | 'first' | 'notCompared' | 'leftOut'>, isCut = false): string {
  const without = figures.leftOut ? ` ${figures.leftOut} ${figures.leftOut === 1 ? 'repository' : 'repositories'} with results in these days ${figures.leftOut === 1 ? 'is' : 'are'} no longer selected or listed, and in no figure here.` : '';
  if (!figures.results) return `${isCut ? 'Not all results were looked at, and none that was is of these days' : 'No scan finished with a result in these days'}, so nothing is known to have changed or not.${without}`;
  const left = [
    figures.first ? `${figures.first} ${figures.first === 1 ? 'was a first result, with' : 'were first results, with'} nothing to compare to` : '',
    figures.notCompared ? `${figures.notCompared} could not be compared, since one of the two read a part, ran other rules, asked other sources or got no whole answer from one, named credentials by another key, or is from before changes were kept or waived findings were listed` : ''
  ].filter(Boolean);
  const compared = `${figures.compared} of ${figures.results} ${figures.results === 1 ? 'result was' : 'results were'} compared with the one before`;
  return `${compared}${left.length ? `; ${left.join('; ')}` : ''}.${isCut ? ' Not all results, or not all that they changed, were looked at, so more may have come and gone than is told here.' : ''} Verified resolved does not say that anybody repaired it.${without}`;
}

export interface AdvisoryFigures {
  readonly affected: number; readonly possible: number;
  /* Of those affected, how many their database rates critical or high. */
  readonly grave: number;
  readonly begun: number; readonly ended: number;
  /* Repositories with a result, those of them that were ever compared with a feed, and those compared as they and the feed are now. */
  readonly of: number; readonly compared: number; readonly current: number;
  /*
   * Of those compared as they and the feed are now, or by the last word there is where nobody reads it any more: of how many a package of the latest result is
   * known to have been compared; of how many of these not every one was; of how many none is known to be; how many were judged by what an earlier scan listed; and how
   * many list no package, so that there was none to compare.
   */
  readonly asked: number; readonly partly: number; readonly unasked: number; readonly earlier: number; readonly empty: number;
  /*
   * Whether there is a figure to give: a package that is known to have been compared, or one that is named all the same, or every repository is known to list none.
   * None named of none compared is no nought, and that one repository lists no package says nothing of the others.
   */
  readonly isKnown: boolean;
  /* Whether more names one of them than was kept, so that each figure is at least what it says. */
  readonly atLeast: boolean;
}
const GRAVE: ReadonlySet<string | null> = new Set(['critical', 'high']);
/* `open` is what is named of these repositories, where the page is of one account and not of all that the answer counts. */
export function advisoryFigures({ advisories }: Posture, rows: readonly RepositoryRow[], open: readonly AdvisoryCount[] = advisories.open): AdvisoryFigures {
  const known = rows.filter(one => one.result).map(one => one.known);
  const current = known.filter(one => one?.current);
  /* While the feed is read, what was compared with the one before says nothing of what this one covers. */
  const byThis = advisories.feed?.lookedAt ? current : known;
  const among = (...which: readonly Compared[]): number => byThis.filter(one => one && which.includes(one.compared)).length;
  const isEmpty = known.length > 0 && known.every(one => one?.compared === 'empty');
  return {
    affected: total(open.map(one => one.affected)), possible: total(open.map(one => one.possible)),
    grave: total(open.filter(one => GRAVE.has(one.severity)).map(one => one.affected)),
    begun: advisories.begun, ended: total(advisories.ended.map(one => one.count)), of: known.length, compared: known.filter(Boolean).length, current: current.length,
    asked: among('all', 'some'), partly: among('some'), unasked: among('none'), earlier: among('earlier'), empty: among('empty'),
    isKnown: isEmpty || open.length > 0 || known.some(one => one && one.compared !== 'empty' && isTold(one)), atLeast: known.some(one => one?.all === false)
  };
}
/* What is known of advisories, and why no more is: the gravest reason first. While nobody reads the feed, no repository is known to be compared with it as it is now, and that is one reason, not one for each. */
export function feedSentence({ advisories: { feed } }: Posture, { compared, current, asked, partly, unasked, earlier, empty, of }: AdvisoryFigures, when: (at: string) => string): string {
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
  const left = [partly ? `Not every package of ${each(partly)} was compared with it` : '', unasked ? `No package of ${each(unasked)} is known to have been compared with it` : ''].filter(Boolean);
  /* What an earlier scan listed was judged by this feed, or by one before it: of what is listed now that says nothing. */
  const since = earlier ? ` ${each(earlier)} ${earlier === 1 ? 'was scanned again since: of what it lists' : 'were scanned again since: of what they list'} now no package is known to have been compared.` : '';
  const none = empty ? ` ${each(empty)} ${empty === 1 ? 'lists' : 'list'} no package, so there was nothing of ${empty === 1 ? 'it' : 'them'} to compare.` : '';
  const all = since ? '' : (asked && ' It covers every package that was compared with it.') || none;
  const covers = left.length ? ` ${left.join('. ')}: of those nothing is said but what an earlier feed stated.` : all;
  const silent = `${feed.source === null || !(feed.lookedAt ? current : compared) ? ' A feed says nothing of what it does not hold.' : covers}${since}`;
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
function inRepository(page: string, { assetId }: View, state: Standing | null = null): string {
  const params = new URLSearchParams({ ...(assetId ? { repo: assetId } : {}), ...(state ? { state } : {}) });
  return `${page}${params.size ? `?${params.toString()}` : ''}`;
}
export const dependenciesLink = (view: View): string => inRepository(`${CODE}/dependencies`, view);
/* All that was checked, or what stands as `state` says of it. */
export const assuranceLink = (view: View, state: Standing | null = null): string => inRepository(`${CODE}/assurance`, view, state);
/* Code review shows one repository at a time, and names it by another word. */
export const reviewLink = ({ assetId }: View): string => `${CODE}${assetId ? `?asset=${assetId}` : ''}`;
export const scanLink = (assetId: string, scanId: string): string => `${CODE}?asset=${assetId}&scan=${scanId}`;
export const activityLink = ({ assetId }: View, stage: string | null = null, dates?: Dates): string =>
  `/workspace/activity${viewAddress({ facets: { ...NO_FACETS, assetId, stage }, scanId: null, everything: false, ...(dates ? { dates } : {}) })}`;

export interface LookItem {
  readonly id: string;
  readonly title: string;
  /* Why it stands where it does, in a few words. */
  readonly why: string;
  readonly severity: Severity | null;
  /* Since when it is so; null where that is no one moment. */
  readonly since: string | null;
  readonly to: string;
}
/* A repository by its own name; with its account's where two of these have the same. */
export function shortName(rows: readonly Pick<PostureRow, 'fullName'>[], fullName: string): string {
  const nameOf = (one: string): string => one.slice(one.indexOf('/') + 1);
  return rows.filter(one => nameOf(one.fullName) === nameOf(fullName)).length > 1 ? fullName : nameOf(fullName);
}
function findingItem(one: FirstFinding, { assets, asOf }: Posture, rows: readonly PostureRow[]): LookItem {
  const days = assets.find(asset => asset.assetId === one.assetId)?.latestSucceeded?.coverage.sla?.[one.severity];
  const isPast = days !== undefined && Date.parse(one.firstSeen) + days * DAY_MS < Date.parse(asOf);
  const id = `${one.assetId}/${one.findingId}`;
  /* Among its own repository's findings: those of a whole workspace may be more than one answer lists. */
  return {
    id, title: one.title, severity: one.severity, since: one.firstSeen, to: `${FINDINGS}${filtersSearch({ ...NO_FILTERS, assetId: one.assetId }, id)}`,
    why: `${severityLabel(one.severity)}, ${verdictLabel(one.verdict).toLowerCase()}${isPast ? ', overdue' : ''} · ${shortName(rows, one.fullName)}`
  };
}
const many = (count: number, one: string, more: string): string => `${count} ${count === 1 ? one : more}`;
export const repositories = (count: number): string => many(count, 'repository', 'repositories');
/* A reason as the records have it, at the beginning of a line. */
export const reasonText = (reason: string): string => { const said = reasonLabel(reason); return `${said.charAt(0).toUpperCase()}${said.slice(1)}`; };
/* Why the service stopped monitoring one that its owner had it monitor. */
const ENDINGS: Readonly<Record<string, string>> = Object.freeze({ expired: 'Approval expired', access_ended: 'Access ended', approver_not_owner: 'The approver is no longer the owner' });
/*
 * What asks for a person, in an order that is always the same: critical findings that are confirmed; then what keeps the
 * figures from being of now; then what others say of what is in use, and earlier results that no longer stand; then
 * whatever else is open, the gravest first. Of one account alone the answer tells neither the monitoring nor how grave
 * the advisories are, so neither is asked for there, and the page says so.
 */
export function lookFirst(posture: Posture, view: View & { readonly account?: string | null }, rows: readonly PostureRow[]): readonly LookItem[] {
  const [{ grave, affected, atLeast: isMoreNamed }, { failed, again, atLeast: isMoreRelied }, { lost, failing }] = [advisoryFigures(posture, rows), assuranceFigures(posture), followedFigures(posture, rows)];
  const lapsed = rows.filter(one => one.stale.includes('authority_lapsed'));
  const inPart = (part: CoveragePart): readonly PostureRow[] => rows.filter(one => coveragePart(one) === part);
  const [unsuccessful, never] = [inPart('unsuccessful'), inPart('never')];
  const named = rows.filter(one => one.known?.affected);
  /* A repository is told of by how many name it, however grave each is: in how many the grave ones are is known only where all of them are. */
  const isSpread = named.length > 1 && grave === affected;
  /* The view, or the one repository it is about: a page that shows some of them then shows that one. */
  const only = (about: readonly PostureRow[]): PostureRow | null => (about.length === 1 ? about[0] ?? null : null);
  const of = (about: readonly PostureRow[]): View => ({ ...view, assetId: only(about)?.assetId ?? view.assetId });
  const which = (about: readonly PostureRow[]): string => { const one = only(about); return one ? shortName(rows, one.fullName) : repositories(about.length); };
  const isSure = (one: FirstFinding): boolean => one.severity === 'critical' && one.verdict === CONFIRMED;
  const items = (is: (one: FirstFinding) => boolean): readonly LookItem[] => posture.first.filter(is).map(one => findingItem(one, posture, rows));
  const group = (count: number, id: string, to: string, title: string, why: string, since: string | null = null): readonly LookItem[] => (count ? [{ id, to, title, why, severity: null, since }] : []);
  /* A count that the answer gives for the whole workspace alone. */
  const ofAll = (count: number): number => (view.account ? 0 : count);
  const least = (isMore: boolean, title: string): string => (isMore ? `At least ${title}` : title);
  const relied = (state: 'again' | 'failed'): string => assuranceLink(of(rows.filter(one => one.relied?.[state])), state);
  const [unfinished, endings] = [only(unsuccessful)?.latest, posture.followed.ended.filter(one => one.what !== 'owner')];
  return [
    ...items(isSure),
    ...group(lapsed.length, 'access', '/workspace/management/integrations', 'Repository access lapsed', `What is shown of ${which(lapsed)} grows old`),
    ...group(unsuccessful.length, 'unsuccessful', of(unsuccessful).assetId ? reviewLink(of(unsuccessful)) : `${CODE}/scans`, 'Last scan did not finish',
      `${unfinished ? `${reasonText(unfinished.reason)} · ` : ''}${which(unsuccessful)}`, unfinished?.finishedAt ?? null),
    ...group(ofAll(lost), 'followed', view.assetId ? reviewLink(view) : activityLink(view, 'watch'), 'Monitoring ended',
      `${(endings.length === 1 ? ENDINGS[endings[0]?.what ?? ''] : null) ?? 'Not by its owner'} · ${repositories(lost)}`),
    ...group(posture.looks ? ofAll(failing) : 0, 'unanswered', reviewLink(view), 'Branch check failed', `A push may be missed until the next · ${repositories(failing)}`),
    ...group(ofAll(grave), 'advisories', dependenciesLink(of(named)), least(isMoreNamed, `${many(grave, 'critical or high advisory matches', 'critical or high advisories match')}`),
      isSpread ? `By version, in ${named.length} repositories` : 'By version, not by whether it can be reached'),
    ...group(again, 'again', relied('again'), least(isMoreRelied, many(again, 'result requires requalification', 'results require requalification')), 'Something under them has changed'),
    ...group(failed, 'failed', relied('failed'), least(isMoreRelied, many(failed, 'assurance check failed', 'assurance checks failed')), 'Checked here or stated by a record'),
    ...items(one => !isSure(one)),
    ...group(never.length, 'never', reviewLink(of(never)), 'Never scanned', `Nothing is known of ${which(never)}`)
  ];
}

/* ---- What each figure is ------------------------------------------------------------------- */

export interface Metric { readonly name: string; readonly counts: string; readonly outOf: string; readonly when: string; readonly not: string }
/* As a reader needs it, beside the figures; docs/reference/METRIC_CONTRACTS.md says where each comes from. */
export const METRICS = Object.freeze([
  { name: 'Open findings', counts: 'Findings of each repository\'s latest result with no decision that still holds them aside.', outOf: 'All findings of those results.', when: 'As last updated, whatever period is chosen.', not: 'How likely a finding is to be used. Severity says how grave it would be, confirmed says how sure the engine is.' },
  { name: 'Overdue', counts: 'Open findings first observed longer ago than their repository gives to act on their severity.', outOf: 'Open findings whose repository names its days.', when: 'As last updated.', not: 'Anything of a finding whose days are not known. Those are counted apart.' },
  { name: 'Repositories covered', counts: 'Selected repositories whose latest scan read every eligible file.', outOf: 'Repositories that are selected and still listed.', when: 'At the latest scan of each. One that is over 30 days old, older than its branch, or from before waived findings were listed is counted as not current.', not: 'Files that no rule reads, and what a repository does not hold.' },
  { name: 'Finding lifecycle', counts: 'New: in a result, and in none before it. Reappeared: found again after a result without it. Verified resolved: in one result, and not in the next that can be compared. One that comes and goes is counted each time.', outOf: 'Results in the period that can be compared with the one before: both read everything and list what is waived, under the same rules, with credentials named by the same key and the same sources, each of which answered in full.', when: 'By the day on which the result was finished.', not: 'Why a finding went, or that anybody repaired it. A renamed file or a changed line gives a finding another name.' },
  { name: 'Monitored repositories', counts: 'Repositories whose owner turned automatic scans on, while that approval stands and is not paused.', outOf: 'Repositories that are selected and still listed.', when: 'As last updated; when each was last observed is said beside it.', not: 'That a branch has not moved since it was last observed.' },
  { name: 'Scan time', counts: 'How long scans waited before they began, and ran until their result: the median, which half of them did not exceed, and p95, which 95 of 100 did not.', outOf: 'Scans that finished with a result in the period, with how many there were.', when: 'In the period chosen.', not: 'Scans that failed or were stopped, which are counted beside it.' },
  { name: 'Advisory matches', counts: 'Advisories of this deployment\'s feed that name a version in use, each once, however many repositories it names. What an earlier feed stated counts until it is taken back.', outOf: 'Packages listed by each repository\'s latest scan that the feed covers, and those of which an earlier feed stated an advisory.', when: 'By the date of what the feed was made from for these repositories, and each repository\'s latest scan.', not: 'Whether the fault can be reached, and anything that the feed does not hold.' },
  { name: 'Current assurance', counts: 'The newest result of each check that passed, with nothing it rests on known to have changed. One whose ground has changed requires requalification.', outOf: 'The newest result of every check.', when: 'As it was last decided. What is pending reassessment is counted as unknown.', not: 'That a result of a record was checked here, whether a trusted builder signed it or it is only stated.' }
] as const satisfies readonly Metric[]);
export type MetricName = (typeof METRICS)[number]['name'];
