/*
 * What this deployment's own feed of advisories says of a repository's packages (ADR-125): judged against the inventory
 * of its latest scan when that changes, and again whenever the feed does, without its code being read. Read strictly, as
 * dependencies-model.ts reads the rest of the same answer. What is said keeps three things apart: a version that is
 * affected, one that may be and why that is not known, and that a feed says nothing of what it does not hold.
 */
import type { Look } from '../assets/assets-model.ts';

export const SEVERITIES = Object.freeze(['critical', 'high', 'moderate', 'low'] as const);
type Severity = (typeof SEVERITIES)[number];
const HOW = Object.freeze(['lock', 'pin', 'range'] as const);
type How = (typeof HOW)[number];
const UNCERTAIN = Object.freeze(['declared', 'unread'] as const);
type Uncertain = (typeof UNCERTAIN)[number];
const BROUGHT = Object.freeze(['inventory', 'advisory'] as const);
type Brought = (typeof BROUGHT)[number];
const ENDINGS = Object.freeze(['withdrawn', 'corrected', 'restated', 'not_declared', 'not_kept'] as const);
type Ending = (typeof ENDINGS)[number];

/* The feed: what was last taken of it, and why the file as it is now was not. */
export interface Feed {
  readonly name: string | null; readonly asOf: string | null; readonly takenAt: string | null; readonly checkedAt: string; readonly problem: string | null; readonly old: boolean;
  /* Whether the service still looks at its file. */
  readonly lookedAt: boolean;
}
/* What the repository was last judged by: whether that is its latest inventory and the feed as it is now, and whether that inventory is of its latest result. */
export interface Judgement {
  readonly asOf: string; readonly judgedAt: string; readonly current: boolean; readonly ofLatest: boolean; readonly whole: boolean;
  readonly components: number; readonly found: number; readonly kept: number;
}
/* An advisory that names a version the repository states. */
export interface KnownAdvisory {
  readonly judgementId: string; readonly advisoryId: string; readonly aliases: readonly string[]; readonly severity: Severity | null; readonly summary: string;
  readonly ecosystem: string; readonly name: string; readonly version: string; readonly source: How; readonly direct: boolean; readonly dev: boolean; readonly path: string;
  /* Why it is not known whether it is affected; null where it is. */
  readonly uncertain: Uncertain | null;
  readonly fixed: string | null; readonly brought: Brought; readonly stated: boolean; readonly inFindings: boolean; readonly since: string;
  readonly ended: { readonly at: string; readonly why: Ending } | null;
}
export interface Known { readonly feed: Feed | null; readonly judged: Judgement | null; readonly found: readonly KnownAdvisory[]; readonly ended: readonly KnownAdvisory[] }

/* ---- Reading: undefined is not what the plane writes, and refuses the whole answer ---- */

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const isBool = (value: unknown): value is boolean => typeof value === 'boolean';
const textOrNull = (value: unknown): value is string | null => value === null || isText(value);
const oneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);

export function readFeed(one: unknown): Feed | null | undefined {
  if (one === null) return null;
  if (!isRecord(one)) return undefined;
  const { name, asOf, takenAt, checkedAt, problem, old, lookedAt } = one;
  if (!textOrNull(name) || !textOrNull(asOf) || !textOrNull(takenAt) || !isText(checkedAt) || !textOrNull(problem) || !isBool(old) || !isBool(lookedAt)) return undefined;
  return { name, asOf, takenAt, checkedAt, problem, old, lookedAt };
}

function readJudgement(one: unknown): Judgement | null | undefined {
  if (one === null) return null;
  if (!isRecord(one)) return undefined;
  const { asOf, judgedAt, current, ofLatest, whole, components, found, kept } = one;
  if (!isText(asOf) || !isText(judgedAt) || !isBool(current) || !isBool(ofLatest) || !isBool(whole) || !isCount(components) || !isCount(found) || !isCount(kept)) return undefined;
  return { asOf, judgedAt, current, ofLatest, whole, components, found, kept };
}

function readEnding(one: Record<string, unknown>): KnownAdvisory['ended'] | undefined {
  if (one.endedAt === null && one.endedReason === null) return null;
  return isText(one.endedAt) && oneOf(ENDINGS, one.endedReason) ? { at: one.endedAt, why: one.endedReason } : undefined;
}

function readAdvisory(one: unknown): KnownAdvisory | undefined {
  if (!isRecord(one)) return undefined;
  const { judgementId, advisoryId, aliases, severity, summary, ecosystem, name, version, source, direct, dev, path, state, uncertain, fixed, brought, stated, inFindings, since } = one;
  if (!isText(judgementId) || !isText(advisoryId) || !Array.isArray(aliases) || !aliases.every(isText) || typeof summary !== 'string') return undefined;
  if (!(severity === null || oneOf(SEVERITIES, severity)) || !isText(ecosystem) || !isText(name) || !isText(version) || !oneOf(HOW, source) || !isText(path)) return undefined;
  if (!isBool(direct) || !isBool(dev) || !textOrNull(fixed) || !oneOf(BROUGHT, brought) || !isBool(stated) || !isBool(inFindings) || !isText(since)) return undefined;
  if (!(uncertain === null || oneOf(UNCERTAIN, uncertain)) || state !== (uncertain === null ? 'affected' : 'possible')) return undefined;
  const ended = readEnding(one);
  if (ended === undefined) return undefined;
  return { judgementId, advisoryId, aliases: [...aliases], severity, summary, ecosystem, name, version, source, direct, dev, path, uncertain, fixed, brought, stated, inFindings, since, ended };
}

const readAll = (list: readonly unknown[]): readonly KnownAdvisory[] | undefined => {
  const read = list.map(readAdvisory);
  return read.every((one): one is KnownAdvisory => one !== undefined) ? read : undefined;
};

/* None said, by a plane of before there was a feed or where no scan succeeded, is null. */
export function readKnown(value: unknown): Known | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isRecord(value) || !Array.isArray(value.found) || !Array.isArray(value.ended)) return undefined;
  const [feed, judged, found, ended] = [readFeed(value.feed), readJudgement(value.judged), readAll(value.found), readAll(value.ended)];
  if (feed === undefined || judged === undefined || !found || !ended) return undefined;
  if (found.some(one => one.ended) || ended.some(one => !one.ended)) return undefined;
  return { feed, judged, found, ended };
}

/* ---- Saying it ---- */

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

const PROBLEMS: Readonly<Record<string, string>> = Object.freeze({
  feed_missing: 'its file is not there, or cannot be opened',
  feed_unreadable: 'its file is not in the form this service reads, or holds something that is not an advisory, so none of it was taken',
  feed_too_large: 'it is larger than this service takes, or more than it keeps beside what was taken before',
  feed_ahead: 'it is dated in the future',
  feed_older: 'it is older than the one taken last',
  feed_same_date: 'it says something else than the one taken last, and is of the same date'
});
/* Why the file as it is now was not taken, and what that leaves; null where nothing is wrong. */
export function feedProblem(feed: Feed): string | null {
  if (!feed.problem) return null;
  const why = PROBLEMS[feed.problem] ?? feed.problem.replaceAll('_', ' ');
  return `The feed as it is now was not taken: ${why}. ${feed.asOf ? 'What is said here is by the one taken last.' : 'Nothing has been judged by it yet.'}`;
}

/* How many advisories name a version of a repository for certain, and how many more may: each once, however many versions it names. */
interface Counts { readonly affected: number; readonly possible: number }
/* As the service counts them beside the findings, whether that is by the latest scan and the feed as it is now, and whether it is of all that was found. */
export interface KnownCount extends Counts { readonly current: boolean; readonly all: boolean }
export function readKnownCount(value: unknown): KnownCount | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isRecord(value) || !isCount(value.affected) || !isCount(value.possible) || !isBool(value.current) || !isBool(value.all)) return undefined;
  return { affected: value.affected, possible: value.possible, current: value.current, all: value.all };
}
/* Said of them in one sentence; null where there is none, which is not said to be clean. */
function countsText({ affected, possible }: Counts): string | null {
  if (affected) return `${plural(affected, 'advisory names', 'advisories name')} a version this repository uses${possible ? `, and ${possible} more may` : ''}.`;
  return possible ? `${plural(possible, 'advisory', 'advisories')} may name a version this repository uses; none does for certain.` : null;
}
/* The same beside the repository's result, and what it is by where that is not the result shown. */
export function countText(count: KnownCount): string | null {
  const counted = countsText(count);
  if (!counted) return null;
  const said = count.all ? counted : `At least ${counted}`;
  return count.current ? said : `${said} That is as it was last judged, and not by its latest scan and the feed as it is now.`;
}

/* Whether a judgement is still to come, which nothing may tell of: one that changes nothing is not recorded. */
export const isAwaited = (known: Known | null): boolean => Boolean(known?.feed?.lookedAt && known.feed.asOf && !known.judged?.current);

/* What the feed says of the repository in one sentence, and never that nothing is wrong. */
export function knownVerdict({ feed, judged, found }: Known): string {
  if (!judged) return feed?.asOf ? 'This repository\'s packages have not been judged by the feed yet.' : 'No feed has been taken yet, so nothing has been judged.';
  const affected = new Set(found.filter(one => one.uncertain === null).map(one => one.advisoryId)).size;
  const counted = countsText({ affected, possible: new Set(found.map(one => one.advisoryId)).size - affected });
  if (counted) return found.length < judged.found ? `At least ${counted}` : counted;
  return judged.found ? `${plural(judged.found, 'match', 'matches')} of an advisory and a version were found, and there is no room to list them here.` : `No advisory the feed holds names a version of ${plural(judged.components, 'package', 'packages')} listed. A feed says nothing of what it does not hold, so this is not a clean result.`;
}

/* What the reader must know beside it. */
export function knownLimits({ feed, judged, found }: Known): readonly string[] {
  return [
    feed && !feed.lookedAt ? 'The service does not read the feed any more, so a change in it, or a newer scan, is not judged.' : null,
    judged && !judged.current && feed?.lookedAt ? 'A newer scan or feed has not been judged yet: that usually takes seconds, and what is shown is from before.' : null,
    judged?.current && !judged.ofLatest ? 'The latest scan published no list of packages, so what is shown is of the last one that did.' : null,
    judged && !judged.whole ? 'The inventory is not whole, so an advisory may be missing here, and none is said to be over because it was not read.' : null,
    judged && judged.kept < judged.found ? `${judged.found} matches of an advisory and a version were found, and the gravest ${judged.kept} are kept. There may be more advisories than are counted here.` : null,
    judged && found.length < judged.kept ? `The gravest ${found.length} of ${judged.kept} matches are listed here: with an inventory of this size there is no room for more.` : null,
    feed?.old ? 'The feed is more than a week old: what was published since is not in it.' : null,
    found.some(one => !one.stated) ? 'One marked “not read again” is known from an earlier inventory; the latest does not say that it is gone.' : null
  ].filter((line): line is string => line !== null);
}
/* What is judged at all: said wherever a judgement is, since what is left out is left out of every one. */
export const JUDGED_WHAT = 'What is judged is each version that a lockfile resolves or a manifest requires exactly, and otherwise the release that a declared range starts at. A range whose start the scan does not read is not judged: one that starts nowhere (* or <2.0), after a version (>1.0), or in more than one place (^3.0 || ^4.0), and any range of Maven, Gradle or NuGet. None of them is seen installed or deployed.';

const SEVERITY_VIEW: Readonly<Record<Severity, { readonly label: string; readonly look: Look }>> = Object.freeze({
  critical: { label: 'Critical', look: { tone: 'critical', glyph: 'cross' } },
  high: { label: 'High', look: { tone: 'serious', glyph: 'alert' } },
  moderate: { label: 'Moderate', look: { tone: 'warning', glyph: 'alert' } },
  low: { label: 'Low', look: { tone: 'neutral', glyph: 'dot' } }
});
const UNRATED = Object.freeze({ label: 'No severity given', look: Object.freeze({ tone: 'neutral', glyph: 'ring' }) satisfies Look });
export const advisorySeverity = (one: Pick<KnownAdvisory, 'severity'>): { readonly label: string; readonly look: Look } => (one.severity ? SEVERITY_VIEW[one.severity] : UNRATED);

/* Each advisory once, with every version of the repository that it names, in the order the service lists them: the gravest first. */
export interface AdvisoryGroup { readonly advisoryId: string; readonly first: KnownAdvisory; readonly matches: readonly KnownAdvisory[] }
export const byAdvisory = (found: readonly KnownAdvisory[]): readonly AdvisoryGroup[] =>
  found.filter((one, at) => found.findIndex(other => other.advisoryId === one.advisoryId) === at)
    .map(first => ({ advisoryId: first.advisoryId, first, matches: found.filter(one => one.advisoryId === first.advisoryId) }));
/* By the severity each was given; one that was given none is not said to be harmless. */
export const RATINGS = Object.freeze([...SEVERITIES, 'unrated'] as const);
export type Rating = (typeof RATINGS)[number];
export const ratingOf = ({ first }: AdvisoryGroup): Rating => first.severity ?? 'unrated';
export const ratings = (groups: readonly AdvisoryGroup[]): readonly { readonly key: Rating; readonly label: string; readonly look: Look; readonly count: number }[] =>
  RATINGS.map(key => ({ key, ...(key === 'unrated' ? UNRATED : SEVERITY_VIEW[key]), count: groups.filter(one => ratingOf(one) === key).length }));

const STATED: Readonly<Record<How, string>> = Object.freeze({ lock: 'resolved by a lockfile', pin: 'required exactly', range: 'where its declared range starts' });
/* Which version, and how it is known: "4.17.20, resolved by a lockfile". Nobody here sees what is installed or deployed. */
export const versionText = (one: KnownAdvisory): string => `${one.version}, ${STATED[one.source]}`;

export const UNSURE: Readonly<Record<Uncertain, string>> = Object.freeze({
  declared: 'May be affected: only a range is declared, and it may accept an affected version. Where it ends is not compared here; a lockfile would say which version it is resolved to.',
  unread: 'May be affected: the version, or the advisory\'s own range, is written in a form that is not compared here.'
});
export function stateText(one: KnownAdvisory): string {
  if (one.uncertain) return UNSURE[one.uncertain];
  return one.fixed ? `Affected. Fixed in ${one.fixed}.` : 'Affected. No fixed version is known here.';
}

/* What brought it, and whether the scan's own findings name it too. */
export function sinceText(one: KnownAdvisory): string {
  const brought = one.brought === 'advisory' ? 'when the advisories changed, and the code did not' : 'when the scan\'s inventory was judged';
  return `${brought}${one.inFindings ? '; the scan\'s findings name it too' : ''}`;
}

export const ENDED: Readonly<Record<Ending, string>> = Object.freeze({
  withdrawn: 'the advisory was withdrawn',
  corrected: 'the advisory was corrected, and says something else of this version now, or nothing',
  restated: 'the repository states this version another way now: exactly where only a range was, or the reverse',
  not_declared: 'a scan that read where this version was declared no longer finds it',
  not_kept: 'more was found than is kept, and this is not among the gravest'
});
export const endedText = (one: KnownAdvisory): string => (one.ended ? ENDED[one.ended.why] : '');
/* The most the service tells of what ended (MAX_ENDED, advisories.rs). */
const MOST_ENDED = 100;
export const endedCount = ({ ended }: Known): string => (ended.length < MOST_ENDED ? String(ended.length) : `the latest ${ended.length}`);
