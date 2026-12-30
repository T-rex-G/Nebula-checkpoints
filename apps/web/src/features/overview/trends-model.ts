/*
 * How the workspace was, day by day or week by week (NX-9, `nv.trends/1`): what was open at the end of each bucket,
 * what came and went in it, and how scans, advisories and earlier results fared. It is a read of its own, so that the
 * figures of now never wait for it. No DOM here.
 *
 * It is read whole or not at all. A bucket of which nothing can be known is null in the answer and stays null here: it
 * is a gap in a chart and never nought. An old total is of the repositories that are counted now.
 */
import { SEVERITIES, isCount, isRecord, isText, oneOf, type Severity } from '../code-security/scan-model.ts';
import { instantOrNull, isInstant } from '../code-security/standing-model.ts';
import { HOWS, areCounts, every, isWithin, row, type How } from './posture-model.ts';

export interface Counted { readonly severity: Severity; readonly verdict: string; readonly count: number }
/* What was open at the end of a bucket, and how many repositories had a result by then: one that had none is in no count. */
export interface OpenThen { readonly withResult: number; readonly counts: readonly Counted[] }
export interface Moved extends Counted { readonly how: How }
export interface Changed { readonly results: number; readonly compared: number; readonly first: number; readonly moved: readonly Moved[] }
interface MovedKind { readonly severity: Severity; readonly how: How; readonly count: number }
/* The same repositories then and now, so that a difference is of the findings and not of how many repositories were read. */
interface Same<T> { readonly repositories: number; readonly then: readonly T[]; readonly now: readonly T[] }
/* How long findings were there that a later comparable result no longer had, in hours; and how many that began alike are there still. */
export interface Lasting { readonly severity: Severity; readonly count: number; readonly p50Hours: number | null; readonly p90Hours: number | null; readonly open: number }
export interface ScansThen { readonly succeeded: number; readonly failed: number; readonly cancelled: number; readonly fenced: number }
export interface ScanReason { readonly state: string; readonly stage: string | null; readonly reason: string; readonly count: number }
export interface ScanTimes { readonly count: number; readonly waitP50: number | null; readonly waitP95: number | null; readonly runP50: number | null; readonly runP95: number | null }
export interface Learned {
  readonly keptFrom: string | null; readonly pushes: number; readonly found: number; readonly superseded: number; readonly lagP50: number | null; readonly lagP95: number | null;
}
interface Rated { readonly severity: string | null; readonly affected: number; readonly possible: number }
export interface AdvisoriesThen { readonly counts: readonly Rated[]; readonly began: number; readonly ended: number }
export interface AssuranceThen { readonly recalled: number; readonly restored: number; readonly revoked: number; readonly written: number }
interface Bucket { readonly from: string; readonly to: string }
/* A list by bucket, in their order: null where nothing can be known of one. */
type ByBucket<T> = readonly (T | null)[];

export interface Trends {
  readonly asOf: string; readonly from: string; readonly to: string; readonly zone: string; readonly bucket: 'day' | 'week';
  readonly assetId: string | null; readonly connectionId: string | null;
  readonly scope: { readonly repositories: number; readonly withResult: number; readonly leftOut: number };
  readonly buckets: readonly Bucket[];
  /*
   * `openCut` where the history is more than one answer looks through, `changesCut` and `lastingCut` where more changed than was looked at.
   * Of the same repositories nothing is told (null) where not all of their history was looked through, and of what was learned where none of it is kept any more.
   */
  readonly open: ByBucket<OpenThen>; readonly openCut: boolean; readonly openSame: Same<Counted> | null;
  readonly changes: ByBucket<Changed>; readonly changesCut: boolean; readonly changesSame: Same<MovedKind> | null;
  readonly lasting: readonly Lasting[]; readonly lastingCut: boolean;
  readonly scans: ByBucket<ScansThen>; readonly scanReasons: readonly ScanReason[]; readonly scanTimes: ScanTimes;
  readonly triggers: readonly { readonly what: string; readonly count: number }[];
  readonly learned: Learned | null;
  readonly advisories: ByBucket<AdvisoriesThen>; readonly advisoriesFrom: string | null;
  readonly assurance: ByBucket<AssuranceThen>;
}

/* ---- Read strictly ------------------------------------------------------------------------------- */

const CONTRACT = 'nv.trends/1';
const isTextOrNull = (value: unknown): boolean => value === null || isText(value);
const areCountsOrNull = (one: Record<string, unknown>, ...names: readonly string[]): boolean => names.every(name => one[name] === null || isCount(one[name]));
const hasSeverity = (one: Record<string, unknown>): boolean => oneOf(SEVERITIES, one.severity) && isCount(one.count);

const readCounted = (one: unknown): Counted | null => row(one, all => hasSeverity(all) && isText(all.verdict));
const readMoved = (one: unknown): Moved | null => row(one, all => hasSeverity(all) && isText(all.verdict) && oneOf(HOWS, all.how));
const readKind = (one: unknown): MovedKind | null => row(one, all => hasSeverity(all) && oneOf(HOWS, all.how));
const readBucket = (one: unknown): Bucket | null => row(one, all => isInstant(all.from) && isInstant(all.to) && all.from < all.to);
const readOpen = (one: unknown): OpenThen | null => row(one, all => isCount(all.withResult) && every(all.counts, readCounted) !== null);
const readChanged = (one: unknown): Changed | null => row(one, all => areCounts(all, 'results', 'compared', 'first') && isWithin(all.compared, all.results) && every(all.moved, readMoved) !== null);
const readLasting = (one: unknown): Lasting | null => row(one, all => hasSeverity(all) && areCountsOrNull(all, 'p50Hours', 'p90Hours') && isCount(all.open) && isWithin(all.p50Hours, all.p90Hours));
const readScans = (one: unknown): ScansThen | null => row(one, all => areCounts(all, 'succeeded', 'failed', 'cancelled', 'fenced'));
const readReason = (one: unknown): ScanReason | null => row(one, all => isText(all.state) && isTextOrNull(all.stage) && isText(all.reason) && isCount(all.count));
const readTimes = (one: unknown): ScanTimes | null => row(one, all => isCount(all.count) && areCountsOrNull(all, 'waitP50', 'waitP95', 'runP50', 'runP95'));
const readTrigger = (one: unknown): Trends['triggers'][number] | null => row(one, all => isText(all.what) && isCount(all.count));
const readLearned = (one: unknown): Learned | null => row(one, all => instantOrNull(all.keptFrom) && areCounts(all, 'pushes', 'found', 'superseded') && areCountsOrNull(all, 'lagP50', 'lagP95'));
const readRated = (one: unknown): Rated | null => row(one, all => isTextOrNull(all.severity) && areCounts(all, 'affected', 'possible'));
const readAdvisories = (one: unknown): AdvisoriesThen | null => row(one, all => every(all.counts, readRated) !== null && areCounts(all, 'began', 'ended'));
const readAssurance = (one: unknown): AssuranceThen | null => row(one, all => areCounts(all, 'recalled', 'restored', 'revoked', 'written'));
const readScope = (one: unknown): Trends['scope'] | null => row(one, all => areCounts(all, 'repositories', 'withResult', 'leftOut') && isWithin(all.withResult, all.repositories));
const readSame = <T,>(one: unknown, read: (each: unknown) => T | null): Same<T> | null => row(one, all => isCount(all.repositories) && every(all.then, read) !== null && every(all.now, read) !== null);

/* What is not known is null and stays it; what is told and cannot be read is undefined, which refuses the answer. */
const known = <T,>(one: unknown, read: (each: unknown) => T | null): T | null | undefined => (one === null ? null : read(one) ?? undefined);
/* One entry for each bucket, and none more. */
function byBucket<T>(list: unknown, count: number, read: (one: unknown) => T | null): ByBucket<T> | undefined {
  if (!Array.isArray(list) || list.length !== count) return undefined;
  const all = list.map(one => known(one, read));
  return all.every(one => one !== undefined) ? all : undefined;
}

export function readTrends(body: unknown): Trends | null {
  if (!isRecord(body) || body.contract !== CONTRACT || (body.bucket !== 'day' && body.bucket !== 'week')) return null;
  const { asOf, from, to, zone, bucket, assetId, connectionId, openCut, changesCut, lastingCut, advisoriesFrom } = body;
  if (!isInstant(asOf) || !isInstant(from) || !isInstant(to) || !isText(zone) || !instantOrNull(advisoriesFrom)) return null;
  if (!(assetId === null || isText(assetId)) || !(connectionId === null || isText(connectionId))) return null;
  if (typeof openCut !== 'boolean' || typeof changesCut !== 'boolean' || typeof lastingCut !== 'boolean') return null;
  const [scope, buckets] = [readScope(body.scope), every(body.buckets, readBucket)];
  if (!scope || !buckets?.length) return null;
  const { length } = buckets;
  const [open, changes, scans] = [byBucket(body.open, length, readOpen), byBucket(body.changes, length, readChanged), byBucket(body.scans, length, readScans)];
  const [advisories, assurance] = [byBucket(body.advisories, length, readAdvisories), byBucket(body.assurance, length, readAssurance)];
  const [openSame, changesSame, learned] = [known(body.openSame, one => readSame(one, readCounted)), known(body.changesSame, one => readSame(one, readKind)), known(body.learned, readLearned)];
  const [lasting, scanReasons, scanTimes, triggers] = [every(body.lasting, readLasting), every(body.scanReasons, readReason), readTimes(body.scanTimes), every(body.triggers, readTrigger)];
  if (!open || !changes || !scans || !advisories || !assurance || !lasting || !scanReasons || !scanTimes || !triggers) return null;
  if (openSame === undefined || changesSame === undefined || learned === undefined) return null;
  return {
    asOf, from, to, zone, bucket, assetId, connectionId, scope, buckets, open, openCut, openSame, changes, changesCut, changesSame, lasting, lastingCut, scans, scanReasons, scanTimes, triggers, learned,
    advisories, advisoriesFrom, assurance
  };
}
