/*
 * Security Assurance Recall (NX-6): an advisory slice, run on synthetic fixtures only.
 *
 * A claim ("no injection in routes/payments.ts") is bound to its asset, revision and artifact, the evidence
 * behind it (identity, engine, ruleset), the policy and version it answers, what it depends on and assumes,
 * how long it stays fresh, and until when the workspace's authority over the asset holds. As change events
 * arrive (pushes, policy and engine changes, authority changes), each claim is recalled as one of:
 *
 *   supported     nothing it depends on has changed, and it is fresh and within authority;
 *   stale         a dependency or assumption changed, the policy or ruleset moved, or it aged out: requalify;
 *   contradicted  a newer fact from an engine shows what the claim says is absent;
 *   unknown       the record cannot say: an event is missing, a push's scope or history is unknown, the claim
 *                 records no dependencies, or authority lapsed. Uncertain stays uncertain; it is never supported.
 *
 * Each status carries its explanation: the dependency and the event that moved it, and whether the link was
 * observed (the same path) or inferred (a path under a dependency's directory). Kepler's appraisal, whether the
 * evidence is of a kind the policy accepts, is computed separately and never changes the status. Nothing here
 * is wired to a route or a store: it is an experiment, measured against a revision-aware CI baseline in
 * test/assurance-recall.test.js and recorded in docs/architecture/mission/NX6_GENESIS.md.
 */

export type RecallStatus = 'supported' | 'stale' | 'contradicted' | 'unknown';
export type DependencyKind = 'path' | 'package' | 'policy' | 'engine';

/* A path ending in "/" is a directory: everything under it is included. */
export interface Dependency {
  readonly kind: DependencyKind;
  readonly ref: string;
}

export interface Claim {
  readonly id: string;
  readonly statement: string;
  readonly asset: string;
  readonly revision: string;
  readonly artifact: string;
  readonly evidence: { readonly id: string; readonly engine: string; readonly ruleset: string };
  readonly policy: { readonly id: string; readonly version: number };
  /* null: the claim records no dependencies, so no change can be judged against it. */
  readonly dependsOn: readonly Dependency[] | null;
  readonly assumptions: readonly Dependency[];
  /* The day the evidence was read, and the asset's last event sequence number at that time. */
  readonly observedDay: number;
  readonly observedSeq: number;
  readonly freshForDays: number | null;
  readonly authorityUntil: number;
  /* What would show the claim false: a fact of this category at or under this path. */
  readonly refutedBy: { readonly category: string; readonly under: string } | null;
  readonly mandatory: boolean;
}

interface EventBase { readonly seq: number; readonly asset: string; readonly day: number }
export type ChangeEvent =
  /* paths null: the push's scope is not known (no diff, or a rewrite). */
  | EventBase & { readonly kind: 'push'; readonly from: string; readonly to: string; readonly paths: readonly string[] | null; readonly packages: readonly string[] }
  | EventBase & { readonly kind: 'policy'; readonly policy: string; readonly version: number }
  | EventBase & { readonly kind: 'engine'; readonly engine: string; readonly ruleset: string }
  | EventBase & { readonly kind: 'authority'; readonly until: number };

export interface Fact {
  readonly asset: string;
  readonly revision: string;
  readonly day: number;
  readonly engine: string;
  readonly category: string;
  readonly path: string;
}

export interface Explanation {
  readonly why: string;
  readonly dependency: Dependency | null;
  readonly seq: number | null;
  readonly relation: 'observed' | 'inferred' | 'none';
}

export interface PolicyTerms {
  readonly version: number;
  readonly engines: readonly string[];
  readonly rulesets: readonly string[];
}

export interface Recalled {
  readonly claim: string;
  readonly status: RecallStatus;
  readonly requalify: boolean;
  readonly appraisal: 'acceptable' | 'insufficient';
  readonly because: readonly Explanation[];
}

/* Weakest to strongest: when several apply, the strongest is the claim's status. */
const ORDER: readonly RecallStatus[] = Object.freeze(['supported', 'stale', 'unknown', 'contradicted']);
const rank = (status: RecallStatus): number => ORDER.indexOf(status);
const explain = (why: string, dependency: Dependency | null = null, seq: number | null = null, relation: Explanation['relation'] = 'none'): Explanation =>
  Object.freeze({ why, dependency, seq, relation });

/* How a changed path meets a dependency's path: the same path is observed, a path under its directory inferred. */
function meets(dependency: Dependency, changed: string): Explanation['relation'] | null {
  if (dependency.kind !== 'path') return null;
  if (changed === dependency.ref) return 'observed';
  return dependency.ref.endsWith('/') && changed.startsWith(dependency.ref) ? 'inferred' : null;
}
const under = (path: string, root: string): boolean => path === root || (root.endsWith('/') && path.startsWith(root));
const sameEvent = (a: ChangeEvent, b: ChangeEvent): boolean => JSON.stringify(a) === JSON.stringify(b);
type Push = Extract<ChangeEvent, { readonly kind: 'push' }>;
const isPush = (event: ChangeEvent): event is Push => event.kind === 'push';

/*
 * The events after the claim was read, for its asset, in sequence order: replayed deliveries of one event
 * count once; two different events under one number, a missing number, or a push that does not continue from
 * the revision before it make the record incomplete.
 */
function eventsAfter(claim: Claim, events: readonly ChangeEvent[]): { readonly ordered: readonly ChangeEvent[]; readonly broken: readonly Explanation[] } {
  const mine = events.filter(event => event.asset === claim.asset && event.seq > claim.observedSeq);
  const bySeq = new Map<number, ChangeEvent[]>();
  mine.forEach(event => bySeq.set(event.seq, [...(bySeq.get(event.seq) ?? []), event]));
  const groups = [...bySeq.entries()].sort(([a], [b]) => a - b);
  const conflicting = groups.filter(([, [first, ...rest]]) => first !== undefined && rest.some(event => !sameEvent(event, first))).map(([seq]) => seq);
  const missing = groups.map(([seq]) => seq).filter((seq, index) => seq !== claim.observedSeq + index + 1).slice(0, 1);
  const ordered = groups.flatMap(([, [first]]) => first === undefined ? [] : [first]);
  const pushes = ordered.filter(isPush);
  const rewritten = pushes.filter((push, index) => push.from !== (pushes[index - 1]?.to ?? claim.revision));
  return {
    ordered,
    broken: [
      ...conflicting.map(seq => explain('two different events were delivered under one sequence number', null, seq)),
      ...missing.map(seq => explain('an event is missing before this one, so a change may not have been seen', null, seq)),
      ...rewritten.map(push => explain('the push does not continue from the revision before it: history was rewritten or a push is missing', null, push.seq))
    ]
  };
}

/* What one event does to a claim: nothing, a reason to requalify, or a reason the record cannot say. */
function effectOf(claim: Claim, deps: readonly Dependency[], event: ChangeEvent, now: number): { readonly status: RecallStatus; readonly because: Explanation } | null {
  if (event.kind === 'push') {
    if (event.paths === null) return { status: 'unknown', because: explain('a push changed an unknown set of files', null, event.seq) };
    const touched = deps.flatMap(dependency => event.paths?.flatMap(path => {
      const relation = meets(dependency, path);
      return relation ? [explain(`${path} changed`, dependency, event.seq, relation)] : [];
    }) ?? []);
    const packages = deps.filter(dependency => dependency.kind === 'package' && event.packages.includes(dependency.ref))
      .map(dependency => explain(`package ${dependency.ref} changed`, dependency, event.seq, 'observed'));
    const first = [...touched, ...packages][0];
    return first ? { status: 'stale', because: first } : null;
  }
  if (event.kind === 'policy') {
    const bound = event.policy === claim.policy.id || deps.some(dependency => dependency.kind === 'policy' && dependency.ref === event.policy);
    return bound && event.version !== claim.policy.version
      ? { status: 'stale', because: explain(`policy ${event.policy} moved to version ${event.version}`, { kind: 'policy', ref: event.policy }, event.seq, 'observed') }
      : null;
  }
  if (event.kind === 'engine') {
    return event.engine === claim.evidence.engine && event.ruleset !== claim.evidence.ruleset
      ? { status: 'stale', because: explain(`${event.engine}'s ruleset changed`, { kind: 'engine', ref: event.engine }, event.seq, 'observed') }
      : null;
  }
  return event.until < now ? { status: 'unknown', because: explain('authority over the asset lapsed', null, event.seq) } : null;
}

/* Kepler's appraisal, apart from currency: is the evidence of an engine and ruleset the policy's current terms accept? */
export function appraise(claim: Claim, terms: Readonly<Record<string, PolicyTerms>>): 'acceptable' | 'insufficient' {
  const policy = Object.hasOwn(terms, claim.policy.id) ? terms[claim.policy.id] : null;
  if (!policy || policy.version !== claim.policy.version) return 'insufficient';
  return policy.engines.includes(claim.evidence.engine) && policy.rulesets.includes(claim.evidence.ruleset) ? 'acceptable' : 'insufficient';
}

/* One claim recalled against the events and facts known on day `now`. */
export function recallClaim(claim: Claim, events: readonly ChangeEvent[], facts: readonly Fact[], now: number,
  terms: Readonly<Record<string, PolicyTerms>>): Recalled {
  const deps = [...(claim.dependsOn ?? []), ...claim.assumptions];
  const { ordered, broken } = eventsAfter(claim, events);
  const effects = ordered.flatMap(event => {
    const effect = effectOf(claim, deps, event, now);
    return effect ? [effect] : [];
  });
  const refuting = claim.refutedBy;
  const contradictions = refuting === null ? [] : facts
    .filter(fact => fact.asset === claim.asset && fact.category === refuting.category && under(fact.path, refuting.under) && fact.day >= claim.observedDay)
    .map(fact => ({ status: 'contradicted' as const, because: explain(`${fact.engine} found ${fact.category} at ${fact.path} in ${fact.revision}`, null, null, 'observed') }));
  const standing = [
    ...(claim.dependsOn === null ? [{ status: 'unknown' as const, because: explain('the claim records no dependencies, so no change can be judged against it') }] : []),
    ...(claim.authorityUntil < now ? [{ status: 'unknown' as const, because: explain('authority over the asset lapsed') }] : []),
    ...(claim.freshForDays !== null && now - claim.observedDay > claim.freshForDays
      ? [{ status: 'stale' as const, because: explain(`the evidence is older than ${claim.freshForDays} days`) }] : []),
    ...broken.map(because => ({ status: 'unknown' as const, because }))
  ];
  const all = [...contradictions, ...standing, ...effects];
  const status = all.reduce<RecallStatus>((worst, effect) => rank(effect.status) > rank(worst) ? effect.status : worst, 'supported');
  return Object.freeze({
    claim: claim.id,
    status,
    requalify: status === 'stale' || status === 'unknown',
    appraisal: appraise(claim, terms),
    because: Object.freeze(all.map(effect => effect.because))
  });
}

/*
 * The baseline: a competent revision-aware CI. It reruns a claim's check when a push it receives changes a
 * path the claim's job filters on, a package when the claim names one, or anything when the job has no filter
 * or the push's file list is unknown. It sees pushes only, in the order they arrive, and no policy, engine,
 * authority, time or fact: what it does not rerun, it reports as still passing.
 */
export function ciBaseline(claim: Claim, events: readonly ChangeEvent[]): RecallStatus {
  const deps = [...(claim.dependsOn ?? []), ...claim.assumptions];
  const reruns = events.some(event => {
    if (event.kind !== 'push' || event.asset !== claim.asset || event.seq <= claim.observedSeq) return false;
    if (event.paths === null || claim.dependsOn === null) return true;
    const paths = event.paths;
    return deps.some(dependency => paths.some(path => meets(dependency, path) !== null)
      || (dependency.kind === 'package' && event.packages.includes(dependency.ref)));
  });
  return reruns ? 'stale' : 'supported';
}
