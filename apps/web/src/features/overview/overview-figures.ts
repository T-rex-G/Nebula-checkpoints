/*
 * The first page's figures over time (NX-9), as its view narrows them: what is told of each bucket of the trends, and
 * how a figure compares with what it was. Everything is a row of the answer or a sum of rows that the view asks for.
 * What the answer does not know stays unknown (null) and is never nought. No DOM here.
 */
import { SEVERITIES, type Severity } from '../code-security/scan-model.ts';
import { DAY_MS, WINDOWS, repositories, type Coverage, type How, type Posture, type PostureRow } from './posture-model.ts';
import type { Counted, Trends } from './trends-model.ts';
import { coverageSplit } from './workspace-overview.ts';
import { datesText, dayText, daysIn, isChosen, type Dates, type OverviewView } from './overview-view.ts';

type Kind = Pick<OverviewView, 'severities' | 'verdict'>;
const total = (counts: readonly number[]): number => counts.reduce((sum, one) => sum + one, 0);
const countOf = (rows: readonly { readonly count: number }[]): number => total(rows.map(one => one.count));

/* ---- A bucket by its days ----------------------------------------------------------------------- */

export interface BucketName { readonly dates: Dates; readonly short: string; readonly full: string }
/* By the calendar of the answer's own zone. */
const calendarOf = ({ zone }: Pick<Trends, 'zone'>): Intl.DateTimeFormat => new Intl.DateTimeFormat('en-CA', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit' });
/* The days of each bucket: the end of one is not in it. */
export function bucketNames({ buckets, zone }: Pick<Trends, 'buckets' | 'zone'>): readonly BucketName[] {
  const calendar = calendarOf({ zone });
  return buckets.map(({ from, to }): BucketName => {
    const dates = { from: calendar.format(Date.parse(from)), to: calendar.format(Date.parse(to) - 1) };
    return { dates, short: dayText(dates.from), full: dates.from === dates.to ? dayText(dates.from, { weekday: 'short' }) : datesText(dates) };
  });
}

/* The history as it was read, with the days it is of in words. It says so itself, so that one of the period before is not told as of the one now chosen. */
export interface History {
  readonly trends: Trends; readonly names: readonly BucketName[]; readonly dates: Dates;
  /* "in 30 days", "on Dec 9", "Dec 1 – Dec 12"; and what the same length of time before it is called. */
  readonly within: string; readonly before: string;
}
export function historyOf(trends: Trends, today: string): History {
  const names = bucketNames(trends);
  const dates = { from: names[0]?.dates.from ?? today, to: names.at(-1)?.dates.to ?? today };
  const days = daysIn(dates);
  const named = days === 1 ? `on ${dayText(dates.from)}` : datesText(dates);
  return { trends, names, dates, within: dates.to === today && days > 1 ? `in ${days} days` : named, before: days === 1 ? 'the day before' : `previous ${days} days` };
}
/* Whether a history is of what the view asks for. */
export const isHistoryOf = ({ trends, dates }: History, asked: Dates & Pick<Trends, 'assetId' | 'connectionId'>): boolean =>
  dates.from === asked.from && dates.to === asked.to && trends.assetId === asked.assetId && trends.connectionId === asked.connectionId;
/* "since Dec 17", of what is known from a later moment on than the period began, and "Dec 5 – Dec 9" where that has ended; null where it is of the whole period. */
export function sinceText({ trends }: Pick<History, 'trends'>, from: string | null): string | null {
  if (from === null || Date.parse(from) <= Date.parse(trends.from)) return null;
  const [calendar, end] = [calendarOf(trends), Date.parse(trends.to)];
  const day = calendar.format(Date.parse(from));
  return end > Date.parse(trends.asOf) ? `since ${dayText(day)}` : datesText({ from: day, to: calendar.format(end - 1) });
}

/* ---- What came, went and stood ------------------------------------------------------------------- */

/* What the results of a bucket changed, and how many of them could say so. */
export interface Life extends Readonly<Record<How, number>> { readonly results: number; readonly compared: number }
export const lifeOf = ({ changes }: Pick<Trends, 'changes'>, kind: Kind): readonly (Life | null)[] => changes.map(one => {
  if (!one) return null;
  const moved = one.moved.filter(isChosen(kind));
  const count = (how: How): number => countOf(moved.filter(each => each.how === how));
  return { new: count('new'), back: count('back'), gone: count('gone'), results: one.results, compared: one.compared };
});
export const lifeTotal = (buckets: readonly (Life | null)[]): Life => {
  const sum = (of: keyof Life): number => total(buckets.map(one => one?.[of] ?? 0));
  return { new: sum('new'), back: sum('back'), gone: sum('gone'), results: sum('results'), compared: sum('compared') };
};

export type Backlog = Readonly<Record<Severity, number>>;
/* What was open at the end of each bucket. Before any repository had a result nothing was known to be open, which is not nought. */
export const backlogOf = ({ open }: Pick<Trends, 'open'>, kind: Kind): readonly (Backlog | null)[] => open.map(one => {
  if (!one?.withResult) return null;
  const chosen = one.counts.filter(isChosen(kind));
  const count = (severity: Severity): number => countOf(chosen.filter(each => each.severity === severity));
  return { critical: count('critical'), serious: count('serious'), warning: count('warning') };
});
export const backlogTotal = (one: Backlog | null): number | null => one && total(SEVERITIES.map(severity => one[severity]));

/* ---- Then and now ---------------------------------------------------------------------------------- */

/* How much more there is than there was, in how many repositories that can be compared. */
export interface Difference { readonly by: number; readonly repositories: number }
/* None where no repository had a result at both ends, or not all of the history was looked through. */
export function openDifference({ openSame }: Pick<Trends, 'openSame'>, kind: Kind): Difference | null {
  if (!openSame?.repositories) return null;
  const count = (rows: readonly Counted[]): number => countOf(rows.filter(isChosen(kind)));
  return { by: count(openSame.now) - count(openSame.then), repositories: openSame.repositories };
}
/* New findings against as many days before. How sure they are is not told of those days, so a view of one kind alone has no comparison. */
export function newDifference({ changesSame }: Pick<Trends, 'changesSame'>, { severities, verdict }: Kind): Difference | null {
  if (!changesSame?.repositories || verdict !== null) return null;
  const count = (rows: typeof changesSame.now): number => countOf(rows.filter(one => one.how === 'new' && (!severities.length || severities.includes(one.severity))));
  return { by: count(changesSame.now) - count(changesSame.then), repositories: changesSame.repositories };
}

/* How many advisories named a version in use at the end of each bucket: null before the first was kept. */
export const matchesOf = ({ advisories }: Pick<Trends, 'advisories'>): readonly (number | null)[] => advisories.map(one => one && total(one.counts.map(each => each.affected)));
/*
 * What advisories name now, by their severity. One of them may name several repositories, so those of one account are as
 * its history counts them at the end of today, and never a sum of its rows: null where that history ends before, or was not
 * read. That none is named says nothing by itself: whether anything was compared is advisoryFigures' to say.
 */
export const namedNow = ({ advisories }: Posture, { account }: Pick<OverviewView, 'account'>, history: History | null, today: string): Posture['advisories']['open'] | null => {
  if (account === null) return advisories.open;
  return history?.dates.to === today ? history.trends.advisories.at(-1)?.counts ?? [] : null;
};
/* What was counted in the buckets that something is known of; null where nothing is of any of them. */
const sumOf = <T,>(buckets: readonly (T | null)[], of: (one: T) => number): number | null => {
  const known = buckets.filter(one => one !== null);
  return known.length ? total(known.map(of)) : null;
};
export const recalledOf = ({ assurance }: Pick<Trends, 'assurance'>): readonly (number | null)[] => assurance.map(one => one && one.recalled);

/*
 * What happened in the period: as the history tells it, and without one as the answer of now does, where that is of the
 * same days and repositories; null where neither knows. What came is not known where no result could be compared, nor is none among those that were looked at, where not all were.
 */
const amongLooked = (count: number, isCut: boolean, compared: number): number | null => (!compared || (isCut && !count) ? null : count);
export const lifeKnown = (life: Life, isCut: boolean): Readonly<Record<How, number | null>> => {
  const known = (how: How): number | null => amongLooked(life[how], isCut, life.compared);
  return { new: known('new'), back: known('back'), gone: known('gone') };
};
/* Whether what the answer of now tells of its days is of the view's: it is of the last so many, and of the whole workspace or one repository. */
export const isOfDays = (posture: Posture, view: OverviewView): boolean => !view.dates && view.account === null && posture.days === view.days;
export interface Happened { readonly fresh: number | null; readonly back: number | null; readonly began: number | null; readonly ended: number | null; readonly recalled: number | null; readonly within: string }
export function happenedIn(posture: Posture, view: OverviewView, history: History | null): Happened {
  if (history) {
    const { trends, within } = history;
    const life = lifeKnown(lifeTotal(lifeOf(trends, view)), trends.changesCut);
    return { fresh: life.new, back: life.back, began: sumOf(trends.advisories, one => one.began), ended: sumOf(trends.advisories, one => one.ended), recalled: sumOf(trends.assurance, one => one.recalled), within };
  }
  const isOfSame = isOfDays(posture, view);
  const compared = total(posture.changes.days.map(one => one.compared));
  const moved = (how: How): number | null => (isOfSame && view.verdict === null
    ? amongLooked(countOf(posture.changes.moved.filter(one => one.how === how && (!view.severities.length || view.severities.includes(one.severity)))), posture.changes.movedTruncated, compared) : null);
  const { begun, ended } = posture.advisories;
  return { fresh: moved('new'), back: moved('back'), began: isOfSame ? begun : null, ended: isOfSame ? countOf(ended) : null, recalled: null, within: `in ${posture.days} days` };
}

/* ---- What was read ------------------------------------------------------------------------------------ */

/* So many days old at the most: a day, a week, thirty days; and older. */
const DAY_AGES = Object.freeze([1, ...WINDOWS.slice(0, -1)]);
/* How much of the repositories was read: as the answer counts them all; of one account's, from their rows. */
export function coverageOf({ coverage, asOf }: Posture, rows: readonly PostureRow[], { account }: Pick<OverviewView, 'account'>): Pick<Coverage, 'repositories' | 'complete' | 'partial' | 'unsuccessful' | 'running' | 'never' | 'current' | 'notCurrent' | 'ages'> & { readonly files: Pick<Coverage['files'], 'eligible' | 'read' | 'of'> } {
  if (coverage && account === null) return coverage;
  const results = rows.flatMap(one => (one.result ? [one.result] : []));
  const days = results.map(one => (Date.parse(asOf) - Date.parse(one.finishedAt ?? one.requestedAt)) / DAY_MS);
  const notCurrent = rows.filter(one => one.result && one.stale.length).length;
  /* As the service adds them up: of the results that say how many files of each kind there were. */
  const counted = results.filter(one => one.coverage.unsupported !== null);
  return {
    ...coverageSplit(rows), repositories: rows.length, current: results.length - notCurrent, notCurrent,
    files: { eligible: total(counted.map(one => one.coverage.eligible)), read: total(counted.map(one => one.coverage.read)), of: counted.length },
    ages: [...DAY_AGES, null].map((upToDays, at) => ({ upToDays, count: days.filter(one => one > (DAY_AGES[at - 1] ?? -1) && (upToDays === null || one <= upToDays)).length }))
  };
}

/* "4,820 of 4,907 files", and in how many repositories where not every result says how many there were; null where none does. */
export function filesText({ files, current, notCurrent }: Pick<ReturnType<typeof coverageOf>, 'files' | 'current' | 'notCurrent'>, unit = ''): string | null {
  const [read, eligible] = [files.read, files.eligible].map(value => value.toLocaleString('en'));
  return files.of ? `${read} of ${eligible}${unit}${files.of < current + notCurrent ? `, in ${repositories(files.of)}` : ''}` : null;
}

/* A small chart says which way a figure goes, and two readings say nothing of that. */
const FEWEST = 3;
export const isDrawable = (values: readonly (number | null)[]): boolean => values.filter(one => one !== null).length >= FEWEST;

/* ---- How long ago ------------------------------------------------------------------------------------- */

const MINUTE_MS = 60_000;
const HOUR_MINUTES = 60;
const DAY_HOURS = 24;
/* From so many hours on, days say more. */
const HOURS_SAID = 48;
/* The time between two moments in one short word: "41 min", "6 h", "12 d". */
export function agoText(at: string, now: string): string {
  const minutes = Math.max(0, Math.round((Date.parse(now) - Date.parse(at)) / MINUTE_MS));
  if (minutes < HOUR_MINUTES) return `${minutes} min`;
  const hours = Math.round(minutes / HOUR_MINUTES);
  return hours < HOURS_SAID ? `${hours} h` : `${Math.round(hours / DAY_HOURS)} d`;
}
/* The same of so many hours. */
export const hoursText = (hours: number): string => (hours < HOURS_SAID ? `${hours} h` : `${Math.round(hours / DAY_HOURS)} d`);
