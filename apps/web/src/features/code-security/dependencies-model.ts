/*
 * An asset's dependencies as the control plane answers for them (ADR-114): the owner's consent to ask third parties
 * about its packages, the package inventory of its latest succeeded scan, each package's checks, and the lookups behind
 * them. Read strictly: anything not in the form the plane writes makes the whole answer unreadable, except a check or a
 * lookup whose status this page does not know, which is kept as null rather than guessed.
 *
 * The words here never call a repository clean unless every package it kept was checked against OSV with a complete
 * answer, from a scan that read the whole repository and kept every package it listed.
 */
import { isCommitSha, isSha256Hex } from '../../../../../packages/contracts/src/ids.ts';
import type { Look } from '../assets/assets-model.ts';
import { matchesOf, readKnown } from './known-model.ts';
import type { Feed, Judgement, Known, KnownAdvisory, Match } from './known-model.ts';
import { limitShort, setsAside, shortCommit } from './scan-model.ts';

export const SOURCES = Object.freeze(['osv', 'deps_dev', 'epss', 'kev'] as const);
export type Source = (typeof SOURCES)[number];
export const CHECK_STATUSES = Object.freeze(['checked', 'unknown', 'unavailable', 'rate_limited', 'quota_exhausted', 'not_asked', 'unsupported'] as const);
export type CheckStatus = (typeof CHECK_STATUSES)[number];
export const LOOKUP_STATUSES = Object.freeze(['asking', 'checked', 'unknown', 'unavailable', 'rate_limited'] as const);
export type LookupStatus = (typeof LOOKUP_STATUSES)[number];

/* Sources empty with registry false is a withdrawal. */
export interface Consent { readonly sources: readonly Source[]; readonly registry: boolean; readonly decidedAt: string; readonly byYou: boolean }
export interface InventoryScan {
  readonly scanId: string; readonly commitSha: string; readonly finishedAt: string; readonly coverageComplete: boolean;
  readonly coverageLimits: readonly string[]; readonly inventory: boolean; readonly listed: number; readonly kept: number; readonly publishedAt: string | null;
}
export interface Check { readonly status: CheckStatus; readonly lookupId: string | null; readonly complete: boolean }
/* A check is null where its status is not one this page knows. */
export interface Component {
  readonly ordinal: number; readonly ecosystem: string; readonly name: string; readonly version: string; readonly purl: string | null;
  readonly source: string; readonly direct: boolean; readonly dev: boolean; readonly path: string;
  readonly advisory: Check | null; readonly advisories: readonly string[]; readonly licence: Check | null; readonly registry: Check | null;
}
export interface Lookup {
  readonly lookupId: string; readonly kind: string; readonly source: string; readonly status: LookupStatus; readonly fromCache: boolean | null;
  readonly askedAt: string; readonly fetchedAt: string | null; readonly httpStatus: number | null; readonly answerSha256: string | null;
  readonly expiresAt: string | null; readonly fresh: boolean; readonly subjects: number;
}
/* Packages by their advisory status; `incomplete` counts the checked ones whose answer was incomplete; `unrecognised` any status this page does not know. */
export interface DependencyCoverage { readonly counts: Readonly<Partial<Record<CheckStatus, number>>>; readonly incomplete: number; readonly unrecognised: number }
export interface Dependencies {
  readonly assetId: string; readonly fullName: string; readonly consent: Consent | null; readonly scan: InventoryScan | null;
  readonly components: readonly Component[]; readonly coverage: DependencyCoverage; readonly lookups: readonly (Lookup | null)[];
  /* What the deployment's own feed of advisories says of them; null where there is none to say it. */
  readonly known: Known | null;
}

/* A package with the advisories of the deployment's own feed that name it, beside what its own check said. */
export interface NamedComponent extends Component { readonly named: readonly KnownAdvisory[] }
const versionKey = ({ ecosystem, name, version }: { readonly ecosystem: string; readonly name: string; readonly version: string }): string => [ecosystem, name, version].join(' ');
export const isNamed = ({ named, advisories }: NamedComponent): boolean => named.length > 0 || advisories.length > 0;
/* Those that an advisory names first, and otherwise in the order the service lists them. */
export function namedComponents({ components, known }: Pick<Dependencies, 'components' | 'known'>): readonly NamedComponent[] {
  const by = (known?.found ?? []).reduce((all, one) => all.set(versionKey(one), [...(all.get(versionKey(one)) ?? []), one]), new Map<string, readonly KnownAdvisory[]>());
  const all = components.map(one => ({ ...one, named: by.get(versionKey(one)) ?? [] }));
  return [...all.filter(isNamed), ...all.filter(one => !isNamed(one))];
}
/* Those whose name, version, ecosystem or file holds every word asked for. */
export function matching(components: readonly NamedComponent[], text: string): readonly NamedComponent[] {
  const words = text.toLowerCase().split(' ').filter(Boolean);
  return components.filter(one => {
    const said = [one.name, one.version, one.ecosystem, one.path].join(' ').toLowerCase();
    return words.every(word => said.includes(word));
  });
}
/*
 * Whether each package listed was compared with the deployment's own feed: it is one of the inventory that was judged,
 * and the feed says that it covers it. Null where nothing of the feed's says so of any, since none was judged, that was
 * of another inventory, or the feed does not say what it covers.
 */
type Compared = (one: Pick<Component, 'ordinal'>) => boolean;
export function comparedWith(judged: Pick<Judgement, 'ofLatest' | 'uncovered'> | null): Compared | null {
  if (!judged?.ofLatest || !judged.uncovered) return null;
  const left = new Set(judged.uncovered);
  return ({ ordinal }) => !left.has(ordinal);
}
/*
 * How many are named, as the page is narrowed by it. That none names one is not that it is sound: a feed says nothing of
 * what its source did not know. And one that was compared with nothing, neither with the deployment's own feed nor by a
 * source its owner allowed, is not one that none names.
 */
export type Naming = 'named' | 'unnamed' | 'uncompared';
/* The judgement of the packages that are listed: one of an earlier scan's says nothing of a package that came since. */
export const judgedOf = ({ known }: Pick<Dependencies, 'known'>): Judgement | null => (known?.judged?.ofLatest ? known.judged : null);
export function namingOf(one: NamedComponent, compared: Compared | null): Naming {
  if (isNamed(one)) return 'named';
  return compared?.(one) || one.advisory?.status === 'checked' ? 'unnamed' : 'uncompared';
}
interface NamingCount { readonly key: Naming; readonly label: string; readonly look: Look; readonly count: number; readonly isUnsure?: boolean }
/* `isJudged` where there is a judgement, of these packages or of an earlier scan's: one that does not say which of these were compared leaves that not known. */
export const namings = (
  components: readonly NamedComponent[], judged: Pick<Judgement, 'found' | 'kept' | 'ofLatest' | 'uncovered'> | null, isJudged = judged !== null
): readonly NamingCount[] => {
  const compared = comparedWith(judged);
  const count = (naming: Naming): number => components.filter(one => namingOf(one, compared) === naming).length;
  return [
    { key: 'named', label: 'Named by an advisory', look: { tone: 'serious', glyph: 'alert' }, count: count('named') },
    { key: 'unnamed', label: judged && judged.kept < judged.found ? 'Named by none listed here' : 'Named by none known here', look: { tone: 'neutral', glyph: 'dot' }, count: count('unnamed') },
    { key: 'uncompared', label: compared || !isJudged ? 'Not compared' : 'Not known to be compared', look: { tone: 'neutral', glyph: 'dash' }, isUnsure: true, count: count('uncompared') }
  ];
};
/*
 * What keeps the matches of a repository from being all there are, or from being of now: it has no list of packages, that
 * was not compared yet, or not since it or the feed changed, it is not whole, or more was found than is listed.
 */
const CONDITIONS = Object.freeze({
  absent: ['No package inventory', 'without a package inventory'], uncompared: ['Not compared yet', 'not compared yet'], due: ['Pending reassessment', 'pending reassessment'],
  partial: ['Partial inventory', 'with a partial inventory'], cut: ['Not all matches listed', 'with more matches than are listed']
} as const);
type Condition = keyof typeof CONDITIONS;
const ALL_CONDITIONS = Object.keys(CONDITIONS) as readonly Condition[];
type Read = Pick<Dependencies, 'scan' | 'known'>;
function conditionsOf({ scan, known }: Read): readonly Condition[] {
  const [feed, judged] = [known?.feed, known?.judged];
  const holds: Readonly<Record<Condition, boolean>> = {
    absent: !scan?.inventory, uncompared: Boolean(scan?.inventory && feed?.takenAt && !judged), due: Boolean(judged && !judged.current && feed?.lookedAt),
    partial: Boolean(scan?.inventory && (!scan.coverageComplete || scan.kept < scan.listed || judged?.whole === false)), cut: Boolean(judged && (known?.found.length ?? 0) < judged.found)
  };
  return ALL_CONDITIONS.filter(one => holds[one]);
}
export const conditionWords = (d: Read): readonly string[] => conditionsOf(d).map(one => CONDITIONS[one][0]);

/*
 * The figures at the head of the page, over the repositories that were read of `all` there are. An advisory is counted
 * once, as on the first page. Where no package is known to have been compared, and none is named all the same, there is
 * no figure, and never a nought.
 */
export interface DependencyFigures {
  readonly affected: number | null; readonly possible: number | null; readonly affectedIn: number | null; readonly isAtLeast: boolean;
  /* Packages listed and kept, in how many repositories, and how many of them the feed is known to have been asked about: null where that is of none, and of some not known. */
  readonly packages: number | null; readonly listed: number; readonly inventories: number; readonly compared: number | null;
  /* Those of a repository that was judged, of which nobody knows whether the feed was asked about them: it does not say what it covers, or that was by an earlier inventory. */
  readonly unsaid: number;
  /* The feed, and the oldest date of what these repositories were compared with. */
  readonly feed: Feed | null; readonly asOf: string | null;
  /* What the list of matches lacks, in a few words each. */
  readonly limits: readonly string[];
}
const total = (numbers: readonly number[]): number => numbers.reduce((sum, one) => sum + one, 0);
export function dependencyFigures(read: readonly Dependencies[], all: number): DependencyFigures {
  const [certain, matches] = [(one: Match): boolean => one.isCertain, matchesOf(read)];
  const inventories = read.flatMap(({ scan }) => (scan?.inventory ? [scan] : []));
  const asked = read.flatMap(one => { const judged = judgedOf(one); return judged?.uncovered ? [judged.components - judged.uncovered.length] : []; });
  const unsaid = total(read.map(one => (one.known?.judged && !judgedOf(one)?.uncovered ? one.scan?.kept ?? 0 : 0)));
  const packages = inventories.length ? total(inventories.map(one => one.kept)) : null;
  const compared = asked.length && (total(asked) || !unsaid) ? total(asked) : null;
  /* Where every repository with a result is known to list no package there is nothing to compare, and that is known, as on the first page. */
  const isEmpty = packages === 0 && read.length === all && read.every(one => !one.scan || (one.scan.inventory && judgedOf(one)?.whole));
  const isKnown = Boolean(compared) || isEmpty || matches.length > 0;
  const feed = read.find(one => one.known?.feed)?.known?.feed ?? null;
  const some = (count: number): string => `${count.toLocaleString('en')} ${count === 1 ? 'repository' : 'repositories'}`;
  const held = ALL_CONDITIONS.map(key => ({ key, count: read.filter(one => conditionsOf(one).includes(key)).length })).filter(one => one.count);
  const left = (packages ?? 0) - (compared ?? 0) - unsaid;
  const ofPackages = (count: number): string => `${count.toLocaleString('en')} of ${(packages ?? 0).toLocaleString('en')} packages`;
  return {
    affected: isKnown ? matches.filter(certain).length : null, possible: isKnown ? matches.filter(one => !certain(one)).length : null,
    affectedIn: isKnown ? read.filter(one => matchesOf([one]).some(certain)).length : null,
    isAtLeast: read.length < all || held.some(one => one.key === 'cut'),
    packages, listed: total(inventories.map(one => one.listed)), inventories: inventories.length, compared, unsaid, feed, asOf: read.flatMap(one => one.known?.feed?.asOf ?? []).sort()[0] ?? null,
    limits: [
      ...(read.length < all ? [`${some(all - read.length)} not read here`] : []), ...(feed?.takenAt && left > 0 ? [`${ofPackages(left)} not compared with the feed`] : []),
      ...(unsaid ? [`${ofPackages(unsaid)} not known to have been compared`] : []),
      ...held.map(({ key, count }) => `${some(count)} ${CONDITIONS[key][1]}`), ...(feed?.old ? ['feed data over a week old'] : []), ...(feed && !feed.lookedAt ? ['feed no longer read by the service'] : [])
    ]
  };
}

/* The order in which the page shows so many repositories: the one asked for, then those that an advisory names, those that one may name, and the rest as they come. */
export function packagesFirst<T extends { readonly assetId: string; readonly known: { readonly affected: number; readonly possible: number } | null }>(rows: readonly T[], asked: string | null): readonly T[] {
  const places: readonly ((row: T) => boolean)[] = [one => one.assetId === asked, one => Boolean(one.known?.affected), one => Boolean(one.known?.possible), () => true];
  const placeOf = (row: T): number => places.findIndex(is => is(row));
  return [...rows].sort((a, b) => placeOf(a) - placeOf(b));
}

const BASE = '/api/code-security/v1/assets';
/* The page with this repository first, whatever its place: it shows only so many. */
export const dependenciesOf = (assetId: string, named: string | null = null): string =>
  `/workspace/security/code/dependencies?repo=${encodeURIComponent(assetId)}${named ? `&package=${encodeURIComponent(named)}` : ''}`;
export const dependenciesPath = (assetId: string): string => `${BASE}/${encodeURIComponent(assetId)}/dependencies`;
export const sbomPath = (assetId: string): string => `${dependenciesPath(assetId)}/sbom`;
export const consentPath = (assetId: string): string => `${dependenciesPath(assetId)}/consent`;

/* ---- Reading: undefined is not what the plane writes, and refuses the whole answer ---- */

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const isBool = (value: unknown): value is boolean => typeof value === 'boolean';
const textOrNull = (value: unknown): value is string | null => value === null || isText(value);
const oneOf = <T extends string>(values: readonly T[], value: unknown): value is T => values.some(one => one === value);
const textList = (value: unknown): value is string[] => Array.isArray(value) && value.every(isText);

function readConsent(one: unknown): Consent | null | undefined {
  if (one === null) return null;
  if (!isRecord(one) || !Array.isArray(one.sources) || !isBool(one.registry) || !isText(one.decidedAt) || !isBool(one.byYou)) return undefined;
  const sources = one.sources.filter((source): source is Source => oneOf(SOURCES, source));
  if (sources.length !== one.sources.length || new Set(sources).size !== sources.length) return undefined;
  return { sources, registry: one.registry, decidedAt: one.decidedAt, byYou: one.byYou };
}

function readScan(one: unknown): InventoryScan | null | undefined {
  if (one === null) return null;
  if (!isRecord(one)) return undefined;
  const { scanId, commitSha, finishedAt, coverageComplete, coverageLimits, inventory, listed, kept, publishedAt } = one;
  if (!isText(scanId) || !isText(commitSha) || !isCommitSha(commitSha) || !isText(finishedAt) || !isBool(coverageComplete) || !textList(coverageLimits)) return undefined;
  if (!isBool(inventory) || !isCount(listed) || !isCount(kept) || !textOrNull(publishedAt)) return undefined;
  return { scanId, commitSha, finishedAt, coverageComplete, coverageLimits: [...coverageLimits], inventory, listed, kept, publishedAt };
}

function readCheck(one: unknown): Check | null | undefined {
  if (!isRecord(one) || !isText(one.status) || !textOrNull(one.lookupId) || !isBool(one.complete)) return undefined;
  return oneOf(CHECK_STATUSES, one.status) ? { status: one.status, lookupId: one.lookupId, complete: one.complete } : null;
}

function readComponent(one: unknown): Component | undefined {
  if (!isRecord(one)) return undefined;
  const { ordinal, ecosystem, name, version, purl, source, direct, dev, path, advisories } = one;
  if (!isCount(ordinal) || !isText(ecosystem) || !isText(name) || typeof version !== 'string' || !textOrNull(purl) || !isText(source)) return undefined;
  if (!isBool(direct) || !isBool(dev) || typeof path !== 'string' || !textList(advisories)) return undefined;
  const advisory = readCheck(one.advisory);
  const licence = readCheck(one.licence);
  const registry = readCheck(one.registry);
  if (advisory === undefined || licence === undefined || registry === undefined) return undefined;
  return { ordinal, ecosystem, name, version, purl, source, direct, dev, path, advisory, advisories: [...advisories], licence, registry };
}

function readLookup(one: unknown): Lookup | null | undefined {
  if (!isRecord(one)) return undefined;
  const { lookupId, kind, source, status, fromCache, askedAt, fetchedAt, httpStatus, answerSha256, expiresAt, fresh, subjects } = one;
  if (!isText(lookupId) || !isText(kind) || !isText(source) || !isText(status) || !(fromCache === null || isBool(fromCache)) || !isText(askedAt)) return undefined;
  if (!textOrNull(fetchedAt) || !(httpStatus === null || isCount(httpStatus)) || !(answerSha256 === null || (isText(answerSha256) && isSha256Hex(answerSha256)))) return undefined;
  if (!textOrNull(expiresAt) || !isBool(fresh) || !isCount(subjects)) return undefined;
  if (!oneOf(LOOKUP_STATUSES, status)) return null;
  return { lookupId, kind, source, status, fromCache, askedAt, fetchedAt, httpStatus, answerSha256, expiresAt, fresh, subjects };
}

function readCoverage(one: unknown): DependencyCoverage | undefined {
  if (!isRecord(one) || !Object.values(one).every(isCount)) return undefined;
  const count = (key: string): number => { const value = one[key]; return isCount(value) ? value : 0; };
  const counts: Partial<Record<CheckStatus, number>> = Object.fromEntries(CHECK_STATUSES.filter(status => Object.hasOwn(one, status)).map(status => [status, count(status)]));
  const unrecognised = Object.keys(one).filter(key => key !== 'incomplete' && !oneOf(CHECK_STATUSES, key)).reduce((sum, key) => sum + count(key), 0);
  return { counts, incomplete: count('incomplete'), unrecognised };
}

/* An asset's dependencies, or null when the answer is not in the form the plane writes. */
export function readDependencies(body: unknown): Dependencies | null {
  if (!isRecord(body) || !isText(body.assetId) || !isText(body.fullName) || !Array.isArray(body.components) || !Array.isArray(body.lookups)) return null;
  const consent = readConsent(body.consent);
  const scan = readScan(body.scan);
  const coverage = readCoverage(body.coverage);
  const components = body.components.map(readComponent);
  const lookups = body.lookups.map(readLookup);
  if (consent === undefined || scan === undefined || coverage === undefined) return null;
  const kept = components.filter((one): one is Component => one !== undefined);
  const read = lookups.filter((one): one is Lookup | null => one !== undefined);
  if (kept.length !== components.length || read.length !== lookups.length) return null;
  if (!scan && kept.length) return null;
  const known = readKnown(body.known);
  if (known === undefined) return null;
  return { assetId: body.assetId, fullName: body.fullName, consent, scan, components: kept, coverage, lookups: read, known };
}

/* ---- Saying it ---- */

const SOURCE_LABELS: Readonly<Record<Source, string>> = Object.freeze({ osv: 'OSV (osv.dev)', deps_dev: 'deps.dev', epss: 'EPSS (FIRST)', kev: 'KEV (CISA)' });
export const sourceLabel = (source: Source): string => SOURCE_LABELS[source];

const CHECK_LABELS: Readonly<Record<CheckStatus, string>> = Object.freeze({
  checked: 'Checked', unknown: 'Unknown: no usable answer', unavailable: 'No answer kept', rate_limited: 'Rate limited by the source',
  quota_exhausted: 'Scan\'s lookup quota used up', not_asked: 'Not asked (no consent)', unsupported: 'Not offered for this ecosystem'
});
/*
 * Whether the consent allows asking about a kind of check: OSV for advisories, deps.dev for licences, each package's
 * registry for its own. A check not asked where it does was not looked up: the plane answers not_asked without reading
 * consent when the deployment has lookups off (lookups.rs), a scan before the consent asked no one, and the plane asks
 * about no package it did not itself read in one of the scan's manifests or lockfiles.
 */
export type CheckKind = 'advisory' | 'licence' | 'registry';
export const allows = (consent: Consent | null, kind: CheckKind): boolean =>
  Boolean(consent && (kind === 'registry' ? consent.registry : consent.sources.includes(kind === 'advisory' ? 'osv' : 'deps_dev')));
const NOT_LOOKED_UP = 'Not looked up (lookups off, scanned before the consent, or not confirmed in a manifest)';
/* A check in a few words, `allowed` as `allows` says for its kind; a checked one whose answer was incomplete says so. */
export function checkLabel(check: Check | null, allowed: boolean): string {
  if (!check) return 'Status not recognised';
  if (check.status === 'not_asked' && allowed) return NOT_LOOKED_UP;
  return check.status === 'checked' && !check.complete ? 'Checked, incomplete' : CHECK_LABELS[check.status];
}

const GOOD: Look = Object.freeze({ tone: 'good', glyph: 'check' });
const PARTIAL: Look = Object.freeze({ tone: 'warning', glyph: 'alert' });
const NOT_ASKED: Look = Object.freeze({ tone: 'neutral', glyph: 'dash' });
const FOUND: Look = Object.freeze({ tone: 'serious', glyph: 'alert' });
export function checkLook(check: Check | null): Look {
  if (check?.status === 'not_asked' || check?.status === 'unsupported') return NOT_ASKED;
  return check?.status === 'checked' && check.complete ? GOOD : PARTIAL;
}
/* Of a package that the deployment's own feed does not cover: what the feed knows of it, it does not say is all there is. */
export const UNCOVERED = Object.freeze({ label: 'Not covered by the feed', look: NOT_ASKED });
/* A package's advisory check: a package with an advisory is marked as found, whatever else is said. */
export const advisoryLook = (component: Component): Look => (component.advisories.length ? FOUND : checkLook(component.advisory));

export const kindLabel = (component: Pick<Component, 'direct' | 'dev'>): string => `${component.direct ? 'Direct' : 'Indirect'}${component.dev ? ', development only' : ''}`;

const plural = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;
const packages = (count: number): string => plural(count, 'package', 'packages');

const STATUS_PHRASES: Readonly<Record<Exclude<CheckStatus, 'checked'>, string>> = Object.freeze({
  not_asked: 'not asked (no consent)', unknown: 'asked, with no usable answer', unavailable: 'not checked: asked, but no answer was kept (the source failed, or the consent or the scan ended first)',
  rate_limited: 'not checked: the source limited the rate of questions', quota_exhausted: 'not checked: the scan\'s lookup quota was used up',
  unsupported: 'not checked: no source is asked about this ecosystem'
});

/* How far the advisory check went, from the plane's own counts: what was checked out of every package it counted, then each other status; `allowed` as `allows` says for advisories. */
export function coverageLines(coverage: DependencyCoverage, allowed: boolean): readonly string[] {
  const { counts, incomplete, unrecognised } = coverage;
  const total = CHECK_STATUSES.reduce((sum, status) => sum + (counts[status] ?? 0), unrecognised);
  const lines = [`${counts.checked ?? 0} of ${packages(total)} checked against OSV.`];
  if (incomplete) lines.push(`${plural(incomplete, 'of those answers was', 'of those answers were')} incomplete.`);
  lines.push(...CHECK_STATUSES.flatMap(status => {
    const count = counts[status] ?? 0;
    if (status === 'checked' || !count) return [];
    const phrase = status === 'not_asked' && allowed ? 'not looked up: lookups are off on this deployment, the scan predates the consent, or the service did not find the package in a manifest itself' : STATUS_PHRASES[status];
    return [`${packages(count)} ${phrase}.`];
  }));
  if (unrecognised) lines.push(`${packages(unrecognised)} with a status this page does not recognise.`);
  return lines;
}

/* The scan's word that its check of advisories left something out, a lockfile it could not inventory among that (scan-worker.ts, coverageOf). */
const CHECK_INCOMPLETE = 'dependency_advisories_incomplete';
/* Why the inventory may not hold every package: the scan's own limits, and packages it listed but did not keep. */
export function scopeLines(scan: InventoryScan): readonly string[] {
  const lines: string[] = [];
  if (!scan.coverageComplete) {
    const limits = scan.coverageLimits.filter(limit => !setsAside([limit])).map(limitShort);
    lines.push(`The scan did not read the whole repository${limits.length ? ` (${limits.join(', ')})` : ''}, so packages may be missing.`);
  }
  if (scan.coverageLimits.includes(CHECK_INCOMPLETE)) lines.push('The scan\'s own check of advisories was incomplete: a version may not have been asked about, or a manifest or lockfile may not be in this list.');
  if (scan.kept < scan.listed) lines.push(`The scan listed ${packages(scan.listed)} and kept ${scan.kept}; the rest are not shown or checked.`);
  return lines;
}

/* Every package kept, checked against OSV with a complete answer, by the plane's counts and by each package. */
function everyChecked(d: Dependencies): boolean {
  const { counts, incomplete, unrecognised } = d.coverage;
  const total = CHECK_STATUSES.reduce((sum, status) => sum + (counts[status] ?? 0), unrecognised);
  return total > 0 && counts.checked === total && incomplete === 0
    && d.components.every(one => one.advisory?.status === 'checked' && one.advisory.complete);
}

/* The advisory result in one sentence; clean only over every package, checked, from a scan that missed none. */
export function advisoryVerdict(d: Dependencies): string {
  const { scan } = d;
  if (!scan) return 'No scan of this repository has succeeded yet, so there is no package inventory and nothing has been checked.';
  if (!scan.inventory) return 'The latest successful scan published no package inventory, so nothing has been checked.';
  const whole = scan.coverageComplete && scan.kept === scan.listed && !scan.coverageLimits.includes(CHECK_INCOMPLETE);
  if (!d.components.length) return whole ? 'The scan found no packages in the manifests and lockfiles it read.' : 'The scan kept no packages, and it did not read or keep everything, so this is not a clean result.';
  const found = d.components.filter(one => one.advisories.length).length;
  const all = everyChecked(d) && whole;
  if (found) return `${plural(found, 'package has', 'packages have')} advisories in OSV.${all ? '' : ' Not every package was checked, so there may be more.'}`;
  if (all) return `No known advisory in OSV for any of the ${packages(d.components.length)}.`;
  return 'No advisory was found in the answers OSV gave, but not every package was checked, so this is not a clean result.';
}

/*
 * The lookups' answers: how many the service's cache still holds as given. Only a lookup with an answer was ever held
 * (lookups.rs keeps an answer's body); one that got none -- unavailable, rate limited, still asking -- is said so.
 */
export function lookupsLine(lookups: readonly (Lookup | null)[]): string | null {
  if (!lookups.length) return null;
  const known = lookups.filter((one): one is Lookup => one !== null);
  const answered = known.filter(one => one.answerSha256 !== null);
  const fresh = answered.filter(one => one.fresh).length;
  const unanswered = known.length - answered.length;
  const unread = lookups.length - known.length;
  const said = [
    ...(answered.length ? [`${fresh} of ${plural(answered.length, 'answered lookup', 'answered lookups')} behind these answers ${fresh === 1 ? 'is' : 'are'} `
      + `still fresh in the service's cache${fresh < answered.length ? ', the rest expired or no longer held' : ''}`] : []),
    ...(unanswered ? [`${plural(unanswered, 'lookup', 'lookups')} got no answer, so none was held`] : []),
    ...(unread ? [`${plural(unread, 'lookup', 'lookups')} had a status this page does not recognise`] : [])
  ].join('; ');
  return `${said}.`;
}

/* What a grant sends: the sources chosen, in the plane's order, each once; null when nothing is chosen, which the plane refuses. */
export function consentBody(sources: readonly Source[], registry: boolean): { readonly sources: readonly Source[]; readonly registry: boolean } | null {
  const chosen = SOURCES.filter(one => sources.includes(one));
  return chosen.length || registry ? { sources: chosen, registry } : null;
}

/* A consent that still allows something to be asked. */
export const isGranted = (consent: Consent | null): boolean => Boolean(consent && (consent.sources.length || consent.registry));
/* Whom its owner allowed to be asked, in a few words. */
export const consentWord = (consent: Consent | null): string =>
  (consent && isGranted(consent) ? [...consent.sources.map(sourceLabel), ...(consent.registry ? ['its packages\' registries'] : [])].join(', ') : 'none');

/* A CycloneDX document, as the plane serves the BOM: of 1.7, or of 1.5 where the plane is one of before. */
export const isCycloneDx = (body: unknown): boolean => isRecord(body) && body.bomFormat === 'CycloneDX' && oneOf(['1.7', '1.5'], body.specVersion);
/* A file name of fixed words and the commit: nothing a repository or a person named, as the workspace's other exports. */
export const sbomName = (commitSha: string): string => `nebulavisory-sbom-${shortCommit(commitSha)}.cdx.json`;
