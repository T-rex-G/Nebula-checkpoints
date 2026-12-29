/*
 * The time of one site: what each of its checks showed at an earlier moment, and what of that appeared and ended between
 * two, worked out from the tries that the service keeps of it (GET /api/assets/v1/sites/{id}/observations, read by
 * sites-model.ts). No DOM here.
 *
 * A finding is there from the read that shows it on, for as long as each later read shows it too. It ended only where a
 * later read succeeded and did not show it. A try that came to nothing says nothing: from then on until the next read
 * that succeeds, what the check showed before is not known to be so still, and is told as that. What happened to the
 * site between two reads nobody saw. The proof and the policy are kept as they are now, and stand here from when they
 * were given.
 */
import { CLASSES, classLabel, sitePath } from '../sites/sites-model.ts';
import type { Check, CheckClass, PastAttempt, Site } from '../sites/sites-model.ts';
import { buildAssessmentGraph } from './assessment-graph.ts';
import type { AssessmentGraph, AssessmentNode } from './assessment-graph.ts';
import type { Change, Happening, Step } from './bench-model.ts';

/* The most tries that the service gives at once: one page of each check is read, and what is older is said to be left out. */
export const TRIES_MOST = 50;
export const triesPath = (assetId: string, one: CheckClass): string => `${sitePath(assetId)}/observations?${new URLSearchParams({ class: one, limit: String(TRIES_MOST) }).toString()}`;
/* The checks of a site that were ever tried, or may be. */
export const triedChecks = (site: Site): readonly CheckClass[] => CLASSES.filter(one => site.policy?.classes.includes(one) || site.checks.some(seen => seen.class === one) || site.observations.some(seen => seen.class === one));

/* The tries of a site's checks, each check's the latest first as they are read; and the checks of which there are older ones. */
export interface Tries { readonly site: Site; readonly of: ReadonlyMap<CheckClass, readonly PastAttempt[]>; readonly cut: readonly CheckClass[] }
export interface SitePast {
  readonly steps: readonly Step[];
  /* The site at a moment: before its first try it has no check that was read. */
  readonly at: (moment: string) => AssessmentGraph;
  readonly between: (first: string, second: string) => SiteComparison;
  /* Every record that was there at one of the instants, as it was last; and what became of each at them, the first instant first. */
  readonly ever: readonly AssessmentNode[];
  readonly happened: readonly Happening<AssessmentNode>[];
  /* What this cannot show, in sentences. */
  readonly limits: readonly string[];
}
export interface ComparedSiteNode extends AssessmentNode { readonly change: Change }
export interface SiteComparison { readonly nodes: readonly ComparedSiteNode[]; readonly edges: AssessmentGraph['edges']; readonly count: Readonly<Record<Change | 'passed', number>> }

/* When a try came to what it came to; one that never ended is dated by when it began. */
const doneAt = ({ endedAt, admittedAt }: PastAttempt): string => endedAt ?? admittedAt;
const isRead = (one: PastAttempt): boolean => one.state === 'recorded';
/* What had been tried of a check by a moment: the last read that succeeded, and whether a try since came to nothing. */
interface Known { readonly read: PastAttempt | undefined; readonly last: PastAttempt | undefined }
function knownAt(tries: readonly PastAttempt[], moment: string): Known {
  const done = tries.filter(one => one.state !== 'under_way' && doneAt(one) <= moment);
  return { last: done[0], read: done.find(isRead) };
}
const isSure = ({ read, last }: Known): boolean => read !== undefined && read === last;

/* The site as its records would have told it at that moment, so that it is told in the same words as now. */
function siteAt({ site, of }: Tries, moment: string): Site {
  const known = [...of].map(([one, tries]) => [one, knownAt(tries, moment)] as const), read = known.flatMap(([one, { read: seen }]) => (seen?.result ? [{ class: one, seen, result: seen.result }] : []));
  const whyNot = (seen: Known): string => (seen.read ? 'last_read_failed' : 'never_read');
  const standing = known.flatMap(([one, seen]): readonly Check[] => (seen.last ? [{ class: one, current: isSure(seen), reason: isSure(seen) ? null : whyNot(seen), due: false, nextDue: null, lastAttempt: seen.last }] : []));
  /* A proof that has ended since stood until then. */
  const stood = site.state === 'expired' && site.verifiedUntil !== null && site.verifiedUntil > moment;
  return {
    ...site, state: stood ? 'verified' : site.state, suspended: false, challenge: null, policy: site.policy && site.policy.approvedAt <= moment ? { ...site.policy, expired: false } : null, checks: standing,
    observations: read.map(({ class: of_, seen, result }) => ({ observationId: seen.observationId, class: of_, observedAt: doneAt(seen), result })),
    findings: read.flatMap(({ seen }) => seen.findings), unjudged: read.flatMap(({ seen }) => seen.unjudged)
  };
}
/* The proof was given on a day: before it, it is not there. */
function graphAt(tries: Tries, moment: string): AssessmentGraph {
  const { nodes, edges } = buildAssessmentGraph([siteAt(tries, moment)]);
  const kept = nodes.filter(one => one.kind !== 'proof' || (one.at !== null && one.at <= moment)), ids = new Set(kept.map(one => one.id));
  return { nodes: kept, edges: edges.filter(edge => ids.has(edge.source) && ids.has(edge.target)) };
}

/* The instants at which what is known of a check changed: another set of findings, a try that came to nothing, and the first read after one. */
function stepsOf({ of, cut }: Tries): readonly Step[] {
  const said = [...of].flatMap(([one, tries]) => {
    const done = tries.filter(each => each.state !== 'under_way').reverse(), name = classLabel(one);
    let shown: ReadonlySet<string> | null = null, isLost = false;
    return done.flatMap((each): readonly Step[] => {
      const at = doneAt(each);
      if (!isRead(each)) { const isNew = !isLost; isLost = true; return isNew ? [{ at, said: `${name}: could not be read`, came: 0, went: 0 }] : []; }
      const now = new Set(each.findings.map(found => found.findingId)), before = shown, wasLost = isLost;
      [shown, isLost] = [now, false];
      /* Whether what the oldest read shows began with it, or was there before, no try that is read here says; and older ones may be kept. */
      if (!before) return [{ at, said: `${name}: the oldest read ${cut.includes(one) ? 'here' : 'kept'}, ${now.size ? `with ${now.size} found` : 'with nothing found'}`, came: 0, went: 0 }];
      const came = [...now].filter(id => !before.has(id)).length, went = [...before].filter(id => !now.has(id)).length;
      if (!came && !went) return wasLost ? [{ at, said: `${name}: read again, and the same`, came: 0, went: 0 }] : [];
      const parts = [came > 0 && `${came} appeared`, went > 0 && `${went} ended`].filter(Boolean).join(', ');
      return [{ at, said: `${name}: ${parts}`, came, went }];
    });
  });
  const instants = [...new Set(said.map(one => one.at))].sort();
  return instants.map(at => { const own = said.filter(one => one.at === at); return { at, said: own.map(one => one.said).join('; '), came: own.reduce((sum, one) => sum + one.came, 0), went: own.reduce((sum, one) => sum + one.went, 0) }; });
}

/*
 * What became of a record between two moments. That one is there or not is known only where its check had been read by
 * then, and not where a try since came to nothing: what a later read shows may have been there already, and what one no
 * longer shows may have gone before.
 */
function changeOf(before: AssessmentNode | undefined, after: AssessmentNode | undefined, moments: readonly (Known | undefined)[]): Change {
  if (moments.some(one => one && !isSure(one))) return 'untold';
  if (!before) return 'began';
  if (!after) return 'ended';
  return before.status === after.status ? 'same' : 'changed';
}
function compared(tries: Tries, first: string, second: string): SiteComparison {
  const [then, now] = [graphAt(tries, first), graphAt(tries, second)], [was, is] = [then, now].map(graph => new Map(graph.nodes.map(one => [one.id, one])));
  const nodes = [...new Set([...now.nodes, ...then.nodes].map(one => one.id))].flatMap((id): readonly ComparedSiteNode[] => {
    const [before, after] = [was?.get(id), is?.get(id)], one = after ?? before;
    if (!one) return [];
    const known = one.check === null ? undefined : tries.of.get(one.check), change = changeOf(before, after, [known && knownAt(known, first), known && knownAt(known, second)]);
    const said: Readonly<Partial<Record<Change, string>>> = { changed: `${before?.status ?? ''} → ${after?.status ?? ''}`, ended: `Ended, was: ${one.status.toLowerCase()}`, began: `Appeared: ${one.status.toLowerCase()}`, untold: `${one.status}, not known at both moments` };
    return [{ ...one, change, isOver: change === 'ended', status: said[change] ?? one.status }];
  });
  const count = (change: Change): number => nodes.filter(one => one.change === change).length, seen = new Set(nodes.map(one => one.id));
  /* What a read in between showed and neither moment has. */
  const passed = new Set([...tries.of].flatMap(([, list]) => list.filter(one => isRead(one) && doneAt(one) > first && doneAt(one) <= second).flatMap(one => one.findings.map(found => `finding:${tries.site.assetId}/${found.findingId}`))).filter(id => !seen.has(id)));
  const edges = new Map([...then.edges, ...now.edges].map(edge => [edge.id, edge]));
  return { nodes, edges: [...edges.values()], count: { changed: count('changed'), began: count('began'), ended: count('ended'), same: count('same'), untold: count('untold'), passed: passed.size } };
}

/* What became of the findings and the checks at each instant, beside the one before it. What a check's oldest read shows may have been there before: that it began is not known. */
function happenedAt({ of }: Tries, steps: readonly Step[], graphs: readonly AssessmentGraph[]): readonly Happening<AssessmentNode>[] {
  const oldest = new Map([...of].map(([one, tries]) => { const first = tries.findLast(isRead); return [one, first ? doneAt(first) : null] as const; }));
  return steps.flatMap(({ at }, nth) => {
    const [before, now] = [graphs[nth - 1]?.nodes ?? [], graphs[nth]?.nodes ?? []].map(nodes => new Map(nodes.filter(one => one.check !== null).map(one => [one.id, one])));
    const came = [...now?.values() ?? []].filter(one => !before?.has(one.id)), went = [...before?.values() ?? []].filter(one => !now?.has(one.id));
    const other = [...now?.values() ?? []].filter(one => { const then = before?.get(one.id); return then !== undefined && then.status !== one.status; });
    return [...came.map(node => ({ at, node, change: nth === 0 || (node.check !== null && oldest.get(node.check) === at) ? 'untold' as const : 'began' as const })), ...other.map(node => ({ at, node, change: 'changed' as const })), ...went.map(node => ({ at, node: { ...node, isOver: true }, change: 'ended' as const }))];
  });
}

const KEPT = 'The tries of a check are kept for 90 days, and what happened between two reads nobody saw.';
const AS_NOW = 'The proof and the policy are told as they are now: earlier ones are in Activity.';
/* The time of a site, from the tries that were read of it. */
export function pastOf(tries: Tries): SitePast {
  const steps = stepsOf(tries), graphs = steps.map(({ at }) => graphAt(tries, at));
  return {
    steps, at: moment => graphAt(tries, moment), between: (first, second) => compared(tries, first, second), happened: happenedAt(tries, steps, graphs),
    ever: [...new Map([...graphs.flatMap(one => one.nodes), ...buildAssessmentGraph([tries.site]).nodes].map(one => [one.id, one])).values()],
    limits: [KEPT, ...(tries.cut.length ? [`Of ${tries.cut.map(classLabel).join(', ')} only the latest ${TRIES_MOST} tries are read here: older ones are in Domains & sites.`] : []), AS_NOW]
  };
}
