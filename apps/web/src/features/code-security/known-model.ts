/*
 * What this deployment's own feed of advisories says of a repository's packages (ADR-125): judged against the inventory
 * of its latest scan when that changes, and again whenever the feed does, without its code being read. Read strictly, as
 * dependencies-model.ts reads the rest of the same answer. What is said keeps three things apart: a version that is
 * affected, one that may be and why that is not known, and that a feed says nothing of what it does not cover: which of
 * the packages those are is told, and that it does not say, where it does not.
 */
import { isSha256Hex } from '../../../../../packages/contracts/src/ids.ts';
import type { Look } from '../assets/assets-model.ts';

export const SEVERITIES = Object.freeze(['critical', 'high', 'moderate', 'low'] as const);
type Severity = (typeof SEVERITIES)[number];
const HOW = Object.freeze(['lock', 'pin', 'range'] as const);
type How = (typeof HOW)[number];
const UNCERTAIN = Object.freeze(['declared', 'unread', 'begins'] as const);
type Uncertain = (typeof UNCERTAIN)[number];
const BROUGHT = Object.freeze(['inventory', 'advisory'] as const);
type Brought = (typeof BROUGHT)[number];
const ENDINGS = Object.freeze(['withdrawn', 'corrected', 'silent', 'restated', 'not_declared', 'not_kept'] as const);
type Ending = (typeof ENDINGS)[number];

/*
 * The feed: what was last taken of it, and why the file as it is now was not. `takenAt` is null where none was ever taken.
 * `asOf` is the oldest date of what the repositories asked about were judged by, and null where that was nothing: the
 * feed's own date is of what others use as well, and is not told.
 */
export interface Feed {
  readonly name: string | null; readonly asOf: string | null; readonly takenAt: string | null; readonly checkedAt: string; readonly problem: string | null; readonly old: boolean;
  /* What it was made from, by a short name. Null where it does not say, and then neither does it say which packages it covers. */
  readonly source: string | null;
  /* Whether the service still looks at its file. */
  readonly lookedAt: boolean;
}
/* What a feed was made from: of which source and ecosystem it was, of what date, and whether it was known to be all that the source had then. What a feed says of a package rests on the last. */
export interface Origin {
  readonly source: string; readonly ecosystem: string; readonly sha256: string; readonly asOf: string; readonly complete: boolean;
  /* How many records the source's own list has, changed since, of which there was nothing: nobody knows whether they are new. */
  readonly absent: number;
}
/* What the repository was last judged by: whether that is its latest inventory and the feed as it is now, and whether that inventory is of its latest result. */
export interface Judgement {
  readonly asOf: string | null; readonly judgedAt: string; readonly current: boolean; readonly ofLatest: boolean; readonly whole: boolean;
  readonly components: number; readonly found: number; readonly kept: number;
  /* The places in that inventory of the packages that the feed did not cover for this workspace; null where it did not say. */
  readonly uncovered: readonly number[] | null;
  /* What that feed was made from, as far as it had something of this repository's packages; nothing where it did not say. */
  readonly sources: readonly Origin[];
}
/* An advisory that names a version the repository states. */
export interface KnownAdvisory {
  readonly judgementId: string; readonly advisoryId: string; readonly aliases: readonly string[]; readonly severity: Severity | null; readonly summary: string;
  readonly ecosystem: string; readonly name: string; readonly version: string; readonly source: How; readonly direct: boolean; readonly dev: boolean; readonly path: string;
  /* Why it is not known whether it is affected; null where it is. */
  readonly uncertain: Uncertain | null;
  readonly fixed: string | null; readonly brought: Brought; readonly stated: boolean; readonly inFindings: boolean; readonly since: string;
  /* The source whose feed stated it last, by its short name; null where that feed did not say where it is from. */
  readonly statedBy: string | null;
  /* Whether it is the word of the feed that was judged by, and not what an earlier one stated and this one is silent of. */
  readonly ofFeed: boolean;
  /* Whether nothing is known of it here but its id: neither what it says nor whose word it was. */
  readonly idOnly: boolean;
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
  const { name, source, asOf, takenAt, checkedAt, problem, old, lookedAt } = one;
  if (!textOrNull(name) || !textOrNull(source) || !textOrNull(asOf) || !textOrNull(takenAt) || !isText(checkedAt) || !textOrNull(problem) || !isBool(old) || !isBool(lookedAt)) return undefined;
  return { name, source, asOf, takenAt, checkedAt, problem, old, lookedAt };
}

const isOrigin = (one: unknown): one is Origin =>
  isRecord(one) && isText(one.source) && isText(one.ecosystem) && isText(one.sha256) && isSha256Hex(one.sha256) && isText(one.asOf) && isBool(one.complete) && isCount(one.absent);

function readJudgement(one: unknown): Judgement | null | undefined {
  if (one === null) return null;
  if (!isRecord(one)) return undefined;
  const { asOf, judgedAt, current, ofLatest, whole, components, found, kept, uncovered, sources } = one;
  if (!textOrNull(asOf) || !isText(judgedAt) || !isBool(current) || !isBool(ofLatest) || !isBool(whole) || !isCount(components) || !isCount(found) || !isCount(kept)) return undefined;
  if (!(uncovered === null || (Array.isArray(uncovered) && uncovered.every(isCount) && uncovered.length <= components))) return undefined;
  if (!Array.isArray(sources) || !sources.every(isOrigin)) return undefined;
  return { asOf, judgedAt, current, ofLatest, whole, components, found, kept, uncovered, sources };
}

function readEnding(one: Record<string, unknown>): KnownAdvisory['ended'] | undefined {
  if (one.endedAt === null && one.endedReason === null) return null;
  return isText(one.endedAt) && oneOf(ENDINGS, one.endedReason) ? { at: one.endedAt, why: one.endedReason } : undefined;
}

function readAdvisory(one: unknown): KnownAdvisory | undefined {
  if (!isRecord(one)) return undefined;
  const { judgementId, advisoryId, aliases, severity, summary, modified, ecosystem, name, version, source, direct, dev, path, state, uncertain, fixed, brought, stated, inFindings, since, statedBy, ofFeed } = one;
  if (!isText(judgementId) || !isText(advisoryId) || !Array.isArray(aliases) || !aliases.every(isText) || typeof summary !== 'string') return undefined;
  if (!(severity === null || oneOf(SEVERITIES, severity)) || !isText(ecosystem) || !isText(name) || !isText(version) || !oneOf(HOW, source) || !isText(path)) return undefined;
  if (!isBool(direct) || !isBool(dev) || !textOrNull(fixed) || !oneOf(BROUGHT, brought) || !isBool(stated) || !isBool(inFindings) || !isText(since) || !textOrNull(statedBy)) return undefined;
  if (!textOrNull(modified) || !isBool(ofFeed)) return undefined;
  if (!(uncertain === null || oneOf(UNCERTAIN, uncertain)) || state !== (uncertain === null ? 'affected' : 'possible')) return undefined;
  const ended = readEnding(one);
  if (ended === undefined) return undefined;
  return { judgementId, advisoryId, aliases: [...aliases], severity, summary, ecosystem, name, version, source, direct, dev, path, uncertain, fixed, brought, stated, inFindings, since, statedBy, ofFeed, idOnly: modified === null, ended };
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
  feed_same_date: 'it says something else than the one taken last, and is of the same date',
  feed_source_older: 'something that it was made from is older than what the one taken last was made from',
  feed_unknown_list: 'it was made for a list of packages that this deployment does not know, so nobody could be told what is in it'
});
/* Why the file as it is now was not taken, and what that leaves; null where nothing is wrong. */
export function feedProblem(feed: Feed): string | null {
  if (!feed.problem) return null;
  const why = PROBLEMS[feed.problem] ?? feed.problem.replaceAll('_', ' ');
  return `The feed as it is now was not taken: ${why}. ${feed.takenAt ? 'What is said here is by the one taken last.' : 'Nothing has been judged by it yet.'}`;
}

/* How many advisories name a version of a repository for certain, and how many more may: each once, however many versions it names. */
interface Counts { readonly affected: number; readonly possible: number }
/* How many of a repository's packages the feed was asked about, as the service says it: all of them where its inventory is whole and the feed covers each. */
const COMPARED = Object.freeze(['all', 'some', 'none'] as const);
/*
 * How much of what the latest result lists is known to have been compared. An inventory that is whole and lists no package leaves nothing to compare (`empty`),
 * and a judgement of an earlier result's packages says nothing of these (`earlier`). Where the service does not say which result it is of, or how many packages
 * that lists, nothing is known (`none`).
 */
export type Compared = (typeof COMPARED)[number] | 'empty' | 'earlier';
function comparedOf({ compared, ofLatest, packages }: { readonly compared: (typeof COMPARED)[number]; readonly ofLatest: unknown; readonly packages: number | null }): Compared {
  if (ofLatest !== true) return ofLatest === false ? 'earlier' : 'none';
  if (compared === 'all' && packages === 0) return 'empty';
  return packages ? compared : 'none';
}
/* As the service counts them beside the findings, whether that is by the latest scan and the feed as it is now, whether it is of all that was found, and how much was compared. */
export interface KnownCount extends Counts { readonly current: boolean; readonly all: boolean; readonly compared: Compared }
export function readKnownCount(value: unknown): KnownCount | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isRecord(value) || !isCount(value.affected) || !isCount(value.possible) || !isBool(value.current) || !isBool(value.all) || !oneOf(COMPARED, value.compared)) return undefined;
  const { affected, possible, current, all, compared, ofLatest, packages } = value;
  if (packages !== undefined && packages !== null && !isCount(packages)) return undefined;
  return { affected, possible, current, all, compared: comparedOf({ compared, ofLatest, packages: packages ?? null }) };
}
/* Whether what is named there is known: something is, or of what the latest result lists a package was compared, or it lists none. A nought is one only then. */
const TOLD: ReadonlySet<Compared> = new Set(['all', 'some', 'empty']);
export const isTold = ({ affected, possible, compared }: KnownCount): boolean => affected + possible > 0 || TOLD.has(compared);
/* What such a count is short of, in a few words beside it; null where it is of every package that is listed. */
const NOTES: Readonly<Record<Compared, string | null>> = Object.freeze({ all: null, some: 'in part', none: 'none known to be compared', empty: 'no package listed', earlier: 'by an earlier scan' });
export const comparedNote = ({ compared }: KnownCount): string | null => NOTES[compared];
/* Said of them in one sentence; null where there is none, which is not said to be clean. */
function countsText({ affected, possible }: Counts): string | null {
  if (affected) return `${plural(affected, 'advisory names', 'advisories name')} a version this repository uses${possible ? `, and ${possible} more may` : ''}.`;
  return possible ? `${plural(possible, 'advisory', 'advisories')} may name a version this repository uses; none does for certain.` : null;
}
const PARTLY: Readonly<Record<Compared, string>> = Object.freeze({
  all: '', some: ' Not every package of it was compared.', none: ' None of its packages is known to have been compared.', empty: '',
  earlier: ' That is by the packages of an earlier scan: of what the latest lists none is known to have been compared.'
});
/* The same beside the repository's result, and what it is by where that is not the result shown. */
export function countText(count: KnownCount): string | null {
  const counted = countsText(count);
  if (!counted) return null;
  const said = `${count.all ? '' : 'At least '}${counted}${PARTLY[count.compared]}`;
  return count.current || count.compared === 'earlier' ? said : `${said} That is as it was last judged, and not by its latest scan and the feed as it is now.`;
}

/* Whether a judgement is still to come, which nothing may tell of: one that changes nothing is not recorded. */
export const isAwaited = (known: Known | null): boolean => Boolean(known?.feed?.lookedAt && known.feed.takenAt && !known.judged?.current);

/* Where no advisory was found: of which packages that is known, and what was not compared, which is never left to be thought of as clean. */
function noneNamed({ components, uncovered, whole, ofLatest }: Judgement): string {
  if (!ofLatest) return 'The feed was last compared with the packages of an earlier scan, and named none of them. Nothing of the latest scan is known to have been compared, so this is not a clean result.';
  if (!components) return whole ? 'The inventory lists no package, so there is none that an advisory could name.' : 'The inventory lists no package, and it is not whole, so this is not a clean result.';
  const listed = plural(components, 'package', 'packages');
  if (!uncovered) return `No advisory the feed holds names a version of ${listed} listed. The feed does not say which packages it covers, so none is known to have been compared, and this is not a clean result.`;
  if (!uncovered.length) {
    const covers = `No advisory of the feed names a version of the ${listed} listed, and the feed covers ${components === 1 ? 'it' : 'all of them'}.`;
    return `${covers} ${whole ? 'It says nothing of what its source did not know by then.' : 'The inventory is not whole, so this is not a clean result.'}`;
  }
  const covered = components - uncovered.length;
  if (!covered) return `The feed covers none of the ${listed} listed, so none was compared, and this is not a clean result.`;
  return `No advisory of the feed names a version of the ${plural(covered, 'package', 'packages')} that it covers. The other ${uncovered.length} of ${components} listed ${uncovered.length === 1 ? 'was' : 'were'} not compared, so this is not a clean result.`;
}

/* What the feed says of the repository in one sentence, and never that nothing is wrong. */
export function knownVerdict({ feed, judged, found }: Known): string {
  if (!judged) return feed?.takenAt ? 'This repository\'s packages have not been judged by the feed yet.' : 'No feed has been taken yet, so nothing has been judged.';
  const affected = new Set(found.filter(one => one.uncertain === null).map(one => one.advisoryId)).size;
  const counted = countsText({ affected, possible: new Set(found.map(one => one.advisoryId)).size - affected });
  if (counted) return found.length < judged.found ? `At least ${counted}` : counted;
  return judged.found ? `${plural(judged.found, 'match', 'matches')} of an advisory and a version were found, and there is no room to list them here.` : noneNamed(judged);
}

/* What the feed was not asked about, where something else is said of the repository first. */
function leftOut({ components, uncovered, ofLatest, current }: Judgement): string | null {
  /* Where the latest scan published no list, that is said by itself. */
  if (!ofLatest) return current ? null : 'That is by the packages of an earlier scan: of what the latest lists none is known to have been compared.';
  if (!uncovered) return 'The feed does not say which packages it covers, so of those that no advisory names none is known to have been compared.';
  return uncovered.length ? `The feed does not cover ${uncovered.length} of its ${plural(components, 'package', 'packages')}: ${uncovered.length === 1 ? 'that one was' : 'those were'} not compared.` : null;
}

/* What a source lists and the copy that was read has nothing of. The feed is silent of it, though it covers the package. */
function absentText({ sources }: Judgement): string | null {
  const absent = sources.filter(one => one.complete).reduce((sum, one) => sum + one.absent, 0);
  return absent ? `The feed's source lists ${plural(absent, 'advisory', 'advisories')} changed after that date, of which the feed has nothing: whether ${absent === 1 ? 'it is' : 'they are'} new, or about a package used here, is not known.` : null;
}

/* What the reader must know beside it. */
export function knownLimits({ feed, judged, found }: Known): readonly string[] {
  return [
    judged?.found ? leftOut(judged) : null,
    judged ? absentText(judged) : null,
    feed && !feed.lookedAt ? 'The service does not read the feed any more, so a change in it, or a newer scan, is not judged.' : null,
    judged && !judged.current && feed?.lookedAt ? 'A newer scan or feed has not been judged yet: that usually takes seconds, and what is shown is from before.' : null,
    judged?.current && !judged.ofLatest ? 'The latest scan published no list of packages, so what is shown is of the last one that did.' : null,
    judged && !judged.whole ? 'The inventory is not whole, so an advisory may be missing here, and none is said to be over because it was not read.' : null,
    judged && judged.kept < judged.found ? `${judged.found} matches of an advisory and a version were found, and the gravest ${judged.kept} are kept. There may be more advisories than are counted here.` : null,
    judged && found.length < judged.kept ? `The gravest ${found.length} of ${judged.kept} matches are listed here: with an inventory of this size there is no room for more.` : null,
    feed?.old ? 'What the feed has of these packages is more than a week old: what was published since is not in it.' : null,
    found.some(one => !one.stated) ? 'One marked “not read again” is known from an earlier inventory; the latest does not say that it is gone.' : null
  ].filter((line): line is string => line !== null);
}
/* Whose words the advisories are, and under which terms: what the databases ask of whoever shows them. One that this page does not know is named as it names itself. */
const SOURCES: Readonly<Record<string, string>> = Object.freeze({
  osv: 'the export of OSV.dev, which gathers the GitHub Advisory Database, the PyPI, Go and RustSec advisory databases, the malicious packages of OpenSSF and others. What an advisory says is the word of its own database, and is under that database\'s licence: Creative Commons Attribution 4.0 for the first three, and CC0 1.0, Apache 2.0 or MIT for most others. Its longer texts, its links and its credits are left out here.',
  nodejs: 'the list of its releases that the Node.js project publishes. Each one that is marked there as a security release is told of whoever runs an earlier release of its line. The project does not mark every release that mended something, so what this list does not name is not known.'
});
/* How old what a feed was made from is, and what may be concluded from it: of an archive that is not known to be whole, nothing where it is silent. */
export function wholeText({ complete, absent }: Pick<Origin, 'complete' | 'absent'>): string {
  if (!complete) return 'not known to be all that its source had, so where it says nothing nothing is known';
  const own = 'as that source\'s own list of its records says';
  return absent ? `all that its source had by then, ${own}, but for ${absent} changed since that may be older` : `all that its source had by then, ${own}`;
}
export const sourceText = (source: string): string => `The feed was made from ${SOURCES[source] ?? source}`;
export const otherSourceText = (source: string): string => `Some of those listed here were stated by another feed, made from ${SOURCES[source] ?? source}`;
export const unnamedText = (count: number): string =>
  `${plural(count, 'advisory', 'advisories')} listed here ${count === 1 ? 'was' : 'were'} stated by a feed that did not say where it is from.`;
export const idOnlyText = (count: number): string =>
  `Of ${plural(count, 'advisory', 'advisories')} listed here only the id was kept: what ${count === 1 ? 'it' : 'they'} said, and whose word that was, is not known here any more.`;
/*
 * Whose words are listed: those of the sources of the feed that was judged by, and beside them what other feeds stated
 * and this one did not take back. Each is told as its own, since the terms are the source's.
 */
export interface Sources { readonly feed: readonly string[]; readonly others: readonly string[]; readonly unnamed: number; readonly idOnly: number }
export function sourcesOf({ judged, found, ended }: Pick<Known, 'found' | 'ended'> & { readonly judged: Pick<Judgement, 'sources'> | null }): Sources {
  const [listed, feed] = [[...found, ...ended], [...new Set(judged?.sources.map(one => one.source) ?? [])]];
  const others = listed.flatMap(({ statedBy }) => (statedBy === null || feed.includes(statedBy) ? [] : [statedBy]));
  const count = (of: readonly KnownAdvisory[]): number => new Set(of.map(one => one.advisoryId)).size;
  return { feed, others: [...new Set(others)], unnamed: count(listed.filter(one => one.statedBy === null && !one.idOnly)), idOnly: count(listed.filter(one => one.idOnly)) };
}

/* What is judged at all: said wherever a judgement is, since what is left out is left out of every one. */
export const JUDGED_WHAT = 'What is judged is each version that a lockfile resolves or a manifest requires exactly, and otherwise the release that a declared range starts at. A range whose start the scan does not read is not judged: one that starts nowhere (* or <2.0), after a version (>1.0), or in more than one place (^3.0 || ^4.0), and any range of Maven, Gradle or NuGet. None of them is seen installed or deployed.';

const SEVERITY_VIEW: Readonly<Record<Severity, { readonly label: string; readonly look: Look }>> = Object.freeze({
  critical: { label: 'Critical', look: { tone: 'critical', glyph: 'cross', severity: 'critical' } },
  high: { label: 'High', look: { tone: 'serious', glyph: 'alert', severity: 'high' } },
  moderate: { label: 'Moderate', look: { tone: 'warning', glyph: 'alert', severity: 'moderate' } },
  low: { label: 'Low', look: { tone: 'neutral', glyph: 'dot', severity: 'low' } }
});
const UNRATED = Object.freeze({ label: 'No severity given', look: Object.freeze({ tone: 'neutral', glyph: 'ring', severity: 'none' }) satisfies Look });
export const advisorySeverity = (one: Pick<KnownAdvisory, 'severity'>): { readonly label: string; readonly look: Look } => (one.severity ? SEVERITY_VIEW[one.severity] : UNRATED);

/* Each advisory once, with every version of the repository that it names, in the order the service lists them: the gravest first. */
export interface AdvisoryGroup { readonly advisoryId: string; readonly first: KnownAdvisory; readonly matches: readonly KnownAdvisory[] }
export const byAdvisory = (found: readonly KnownAdvisory[]): readonly AdvisoryGroup[] =>
  found.filter((one, at) => found.findIndex(other => other.advisoryId === one.advisoryId) === at)
    .map(first => ({ advisoryId: first.advisoryId, first, matches: found.filter(one => one.advisoryId === first.advisoryId) }));
/*
 * Each advisory once over several repositories, however many of them and of their versions it names, which is how the
 * first page counts it. It is certain where it is of one of them. The gravest comes first, and what is certain before what may be.
 */
export interface Place { readonly assetId: string; readonly fullName: string; readonly match: KnownAdvisory }
export interface Match extends AdvisoryGroup { readonly places: readonly Place[]; readonly isCertain: boolean }
export function matchesOf(repositories: readonly { readonly assetId: string; readonly fullName: string; readonly known: Known | null }[]): readonly Match[] {
  const all = repositories.flatMap(({ assetId, fullName, known }) => (known?.found ?? []).map((match): Place => ({ assetId, fullName, match })));
  const by = all.reduce((groups, one) => groups.set(one.match.advisoryId, [...(groups.get(one.match.advisoryId) ?? []), one]), new Map<string, readonly Place[]>());
  const rank = (one: Match): number => RATINGS.indexOf(ratingOf(one));
  return [...by].flatMap(([advisoryId, places]): readonly Match[] => {
    const matches = places.map(one => one.match);
    /* One of which only the id was kept says nothing of itself, where another still does. */
    const first = matches.find(one => !one.idOnly) ?? matches[0];
    return first ? [{ advisoryId, places, matches, first, isCertain: matches.some(one => one.uncertain === null) }] : [];
  }).sort((a, b) => rank(a) - rank(b) || Number(b.isCertain) - Number(a.isCertain) || a.advisoryId.localeCompare(b.advisoryId));
}
/* By the severity each was given; one that was given none is not said to be harmless. */
export const RATINGS = Object.freeze([...SEVERITIES, 'unrated'] as const);
export type Rating = (typeof RATINGS)[number];
export const ratingOf = ({ first }: AdvisoryGroup): Rating => first.severity ?? 'unrated';
export const ratings = (groups: readonly AdvisoryGroup[]): readonly { readonly key: Rating; readonly label: string; readonly look: Look; readonly count: number }[] =>
  RATINGS.map(key => ({ key, ...(key === 'unrated' ? UNRATED : SEVERITY_VIEW[key]), count: groups.filter(one => ratingOf(one) === key).length }));

const STATED: Readonly<Record<How, string>> = Object.freeze({ lock: 'resolved by a lockfile', pin: 'required exactly', range: 'where its declared range starts' });
/* Which version, and how it is known: "4.17.20, resolved by a lockfile". Nobody here sees what is installed or deployed. */
export const statedText = (one: Pick<KnownAdvisory, 'source'>): string => STATED[one.source];
export const versionText = (one: KnownAdvisory): string => `${one.version}, ${statedText(one)}`;

export const UNSURE: Readonly<Record<Uncertain, string>> = Object.freeze({
  declared: 'May be affected: only a range is declared, and it may accept an affected version. Where it ends is not compared here; a lockfile would say which version it is resolved to.',
  unread: 'May be affected: the version, or the advisory\'s own range, is written in a form that is not compared here.',
  begins: 'May be affected: its source says which release mended something, and not since which release there was something to mend.'
});
export function stateText(one: KnownAdvisory): string {
  if (one.uncertain) return UNSURE[one.uncertain];
  return one.fixed ? `Affected. Fixed in ${one.fixed}.` : 'Affected. No fixed version is known here.';
}

/* What brought it, and whether the scan's own findings name it too. */
export function sinceText(one: KnownAdvisory): string {
  const brought = one.brought === 'advisory' ? 'the advisories changed, the code did not' : 'the scan\'s inventory was compared';
  return `${brought}${one.inFindings ? '; also among the scan\'s findings' : ''}`;
}

/* Beside the feed's name and date, which are not those of a word that an earlier feed gave. */
export const earlierText = ({ ofFeed }: Pick<KnownAdvisory, 'ofFeed'>): string => (ofFeed ? '' : ' Stated by an earlier feed, and not by this one.');

export const ENDED: Readonly<Record<Ending, string>> = Object.freeze({
  withdrawn: 'the advisory was withdrawn',
  corrected: 'the advisory was corrected, and says something else of this version now',
  silent: 'its source says nothing of it any more, and not why: it may have been corrected, withdrawn or left out',
  restated: 'the repository states this version another way now: exactly where only a range was, or the reverse',
  not_declared: 'a scan that read where this version was declared no longer finds it',
  not_kept: 'more was found than is kept, and this is not among the gravest'
});
export const endedText = (one: KnownAdvisory): string => (one.ended ? ENDED[one.ended.why] : '');
/* The most the service tells of what ended (MAX_ENDED, advisories.rs). */
const MOST_ENDED = 100;
export const endedCount = ({ ended }: Known): string => (ended.length < MOST_ENDED ? String(ended.length) : `the latest ${ended.length}`);
