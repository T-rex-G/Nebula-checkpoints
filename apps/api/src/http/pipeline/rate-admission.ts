/*
 * API rate admission: 300 requests a minute for each caller, and 3,000 for
 * each network (ADR-105).
 *
 * A caller is who the request can be shown to be, never who it says it is:
 * a principal whose account session the database found live and confirmed, a
 * provider subject whose token verified, a GitHub session the server sealed
 * (where GitHub still signs people in), or else the network the request came
 * from (platform/rate-limit/rate-limit-network.ts). The step is told who that
 * is by the composition, which knows the sessions (`classify`); it decides
 * here, in two stages, and the order of the stages is the design.
 *
 * Stage one asks nothing of anyone. Every request is counted in this
 * process's own buckets first: the network's anonymous traffic, or -- for a
 * request that presents a credential the server can recognise as its own
 * without a read -- the network's credentialed traffic and that credential's
 * own bucket. Those are bounds on work, not the limit: they keep a flood from
 * one network, forged or real, from becoming a flood of database reads, and a
 * stranger's anonymous traffic is counted apart from credentialed traffic, so
 * it never spends what a signed-in caller at the same address needs to be
 * looked up at all. A refusal the shared counter gave is remembered here
 * until its window closes, so a caller being throttled costs no queries.
 *
 * Stage two is the limit. Who the request is, validated -- for an account
 * session that is one read, which the route's guard then reuses -- is counted
 * in the shared counter together with its network's aggregate, in one
 * statement: the caller's own allowance first, and only within it the
 * network's. The aggregate is what keeps shared-network fairness from being
 * an open door: ten callers' worth of admitted traffic from one network and no
 * more, and since only admitted requests reach it, traffic its own caller's
 * limit refused cannot spend it.
 *
 * A sign-in is the one request whose caller is not known until its body is
 * read: its turn is taken by the route once the token verified
 * (`admitDeferred`), before anything is asked of the database. The route takes
 * that turn whatever the step made of the request -- deferred, or counted as
 * the caller its spelling or framing looked like -- and a request the step
 * never let through is refused, so no request reaches the route's work
 * uncounted as the caller the route names.
 *
 * Nothing the counter cannot answer is ever read as permission, and where the
 * deployment has a shared counter nothing is ever counted only here instead:
 * a counter that fails, or answers in a shape it cannot have, refuses with
 * RATE_LIMIT_UNAVAILABLE. Without a database this process is the only
 * counter there is, and its own buckets are the limit.
 */
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { AdmissionCountRequest, AdmissionVerdict } from '../../platform/rate-limit/rate-limit-store.ts';

export const API_RATE_WINDOW_MS = 60000;
export const API_RATE_LIMIT = 300;
/* What one caller's own bucket refuses outright in this process, whatever the counter says: the limit and thirty more. */
export const LOCAL_ADMISSION_CEILING = API_RATE_LIMIT + 30;
/*
 * What everything admitted from one network may come to: ten callers at their whole allowance, so a network shared by many
 * people keeps working while the traffic one network can send stays bounded (ADR-105 gives the arithmetic).
 */
export const NETWORK_RATE_LIMIT = 10 * API_RATE_LIMIT;
/* What one network's traffic of one kind may come to in this process before any of it is looked up: the aggregate and a tenth. */
export const NETWORK_LOCAL_CEILING = NETWORK_RATE_LIMIT + NETWORK_RATE_LIMIT / 10;
/*
 * The local buckets and remembered refusals kept at most. Past it, windows long closed go first and then the oldest, down
 * to nine tenths: one sweep pays for the next tenth's worth of new keys, so a flood of new keys costs a constant per key.
 */
const MAX_TRACKED = 20000;
const KEPT_AFTER_SWEEP = MAX_TRACKED * 0.9;
const STALE_MS = 2 * API_RATE_WINDOW_MS;

const REFUSED = 'Rate limit: slow down a little';

/* The shared counter: `RateLimitStore.countAdmission` in a deployment with a database. */
export interface RateCounter {
  countAdmission(request: AdmissionCountRequest): Promise<AdmissionVerdict>;
}

/* A local bucket a request is counted in before anything is asked, and what it holds in a window. */
export interface AdmissionBound {
  readonly key: string;
  readonly ceiling: number;
}

/* What the composition says of a request: everything here is a keyed digest, never an address, a session or a token. */
export interface AdmissionClaim {
  /* The aggregate of the network the request came from. */
  readonly network: string;
  /* Stage one: the local buckets it is counted in first. */
  readonly bounds: readonly AdmissionBound[];
  /* Stage two: who it is counted as, once validated. Absent where its route takes its turn (`admitDeferred`). */
  readonly identity?: () => string | Promise<string>;
  /* Where a refusal of that identity is remembered as well, so the credential that led to it is refused without a read. */
  readonly remember?: readonly string[];
}

export interface RateAdmissionOptions {
  readonly classify: (req: Request) => AdmissionClaim;
  /* The shared counter, or null where this process is the only counter there is. */
  readonly counter: () => RateCounter | null;
  /* Whether the deployment counts in a shared counter: then a missing one refuses, and nothing is counted only here. */
  readonly distributed: boolean;
  readonly now?: () => number;
}

interface Bucket { t: number; n: number }

/*
 * The turn a route may take on a request the step let through, counting it as a caller only the route can name: left on
 * every request the step admits, kept by the request, gone with it, and taken once.
 */
type RouteTurn = (res: Response, identity: string) => Promise<boolean>;
const routeTurns = new WeakMap<object, RouteTurn>();

/* Every request the step let through, whatever its route made of the turn since: the request log has a line for these alone. */
const letThrough = new WeakSet<object>();
export const wasAdmitted = (req: object): boolean => letThrough.has(req);

function refuse(res: Response, retryAfterMs: number): false {
  const seconds = Math.ceil(retryAfterMs / 1000);
  if (Number.isSafeInteger(seconds) && seconds > 0) res.setHeader('Retry-After', String(seconds));
  res.status(429).json({ error: REFUSED });
  return false;
}

/*
 * A counter that cannot answer has not said this caller is within their
 * limit, and a local count would answer "well within" on every instance that
 * has not seen them. Refuse, and say it is the limiter that is unavailable
 * rather than the caller who is over.
 */
function unavailable(res: Response): false {
  res.status(503).json({ error: 'Request limits cannot be checked right now; retry shortly', code: 'RATE_LIMIT_UNAVAILABLE' });
  return false;
}

export function apiRateAdmission({ classify, counter, distributed, now: clock = Date.now }: RateAdmissionOptions): RequestHandler {
  const buckets = new Map<string, Bucket>();
  const refusals = new Map<string, number>();

  /* Bounded, whatever is sent: windows long closed go first, then the oldest. */
  function prune(at: number): void {
    if (buckets.size > MAX_TRACKED) {
      for (const [key, bucket] of buckets) if (at - bucket.t > STALE_MS) buckets.delete(key);
      for (const key of buckets.keys()) { if (buckets.size <= KEPT_AFTER_SWEEP) break; buckets.delete(key); }
    }
    if (refusals.size > MAX_TRACKED) {
      for (const [key, until] of refusals) if (until <= at) refusals.delete(key);
      for (const key of refusals.keys()) { if (refusals.size <= KEPT_AFTER_SWEEP) break; refusals.delete(key); }
    }
  }

  function bump(key: string, at: number): Bucket {
    let bucket = buckets.get(key);
    if (!bucket || at - bucket.t > API_RATE_WINDOW_MS) { bucket = { t: at, n: 0 }; buckets.set(key, bucket); }
    bucket.n += 1;
    return bucket;
  }

  /* How long a remembered refusal of any of these keys still holds, or 0. */
  function refusedFor(keys: readonly string[], at: number): number {
    let longest = 0;
    for (const key of keys) {
      const until = refusals.get(key);
      if (until !== undefined && until > at) longest = Math.max(longest, until - at);
    }
    return longest;
  }

  function remember(keys: readonly string[], until: number): void {
    for (const key of keys) refusals.set(key, Math.max(refusals.get(key) ?? 0, until));
  }

  /* Stage two: the validated caller, counted with its network. */
  async function decide(res: Response, claim: AdmissionClaim, identity: string): Promise<boolean> {
    const at = clock();
    const held = refusedFor([identity, claim.network], at);
    if (held > 0) return refuse(res, held);
    const store = counter();
    if (!store) {
      if (distributed) return unavailable(res);
      /* Without a database this process is the only counter there is, and its own buckets are the limit. */
      const own = bump(`${identity}#limit`, at);
      if (own.n > API_RATE_LIMIT) { remember([identity, ...(claim.remember ?? [])], own.t + API_RATE_WINDOW_MS); return refuse(res, own.t + API_RATE_WINDOW_MS - at); }
      const shared = bump(`${claim.network}#limit`, at);
      if (shared.n > NETWORK_RATE_LIMIT) { remember([claim.network], shared.t + API_RATE_WINDOW_MS); return refuse(res, shared.t + API_RATE_WINDOW_MS - at); }
      return true;
    }
    let verdict: AdmissionVerdict;
    try {
      verdict = await store.countAdmission({
        namespace: 'api', key: identity, aggregateKey: claim.network, windowMs: API_RATE_WINDOW_MS,
        limit: API_RATE_LIMIT, aggregateLimit: NETWORK_RATE_LIMIT,
        /* The window this limiter has always kept: it reopens once MORE than sixty seconds have passed. */
        inclusiveReset: false
      });
    } catch {
      return unavailable(res);
    }
    if (verdict.allowed) return true;
    const until = clock() + verdict.retryAfterMs;
    if (verdict.refusedBy === 'aggregate') remember([claim.network], until);
    else remember([identity, ...(claim.remember ?? [])], until);
    return refuse(res, verdict.retryAfterMs);
  }

  return function apiRateAdmissionStep(req: Request, res: Response, next: NextFunction): void {
    let claim: AdmissionClaim;
    try {
      claim = classify(req);
    } catch {
      unavailable(res);
      return;
    }
    const at = clock();
    prune(at);

    /* Stage one, asking nothing: a refusal already given, then this process's own bounds. */
    const held = refusedFor([claim.network, ...claim.bounds.map(bound => bound.key)], at);
    if (held > 0) { refuse(res, held); return; }
    for (const bound of claim.bounds) {
      const bucket = bump(bound.key, at);
      if (bucket.n > bound.ceiling) {
        remember([bound.key], bucket.t + API_RATE_WINDOW_MS);
        refuse(res, bucket.t + API_RATE_WINDOW_MS - at);
        return;
      }
    }

    /* The route's turn, should it name the caller: counted with the request's network, and only that caller's refusal remembered. */
    const turn: RouteTurn = (answer, named) => decide(answer, { network: claim.network, bounds: [] }, named);
    const pass = (): void => { letThrough.add(req); routeTurns.set(req, turn); next(); };
    const { identity } = claim;
    if (!identity) {
      /* Only its route can name its caller, once it knows who is asking; until then nothing has been asked of anyone. */
      pass();
      return;
    }
    Promise.resolve()
      .then(identity)
      .then(
        validated => decide(res, claim, validated).then(admitted => { if (admitted) pass(); }),
        () => { unavailable(res); }
      )
      .catch(() => { if (!res.headersSent) unavailable(res); });
  };
}

/*
 * A route's turn on a request whose caller only it can name (a sign-in, once
 * its token verified): counted as `identity` with the request's network, and
 * a refusal answered here. The turn is taken whatever the step made of the
 * request: one it deferred is counted here for the first time, and one whose
 * spelling or framing it took for another caller's is counted again, as this
 * one, so no spelling of a request escapes the route's count. A request the
 * step never let through has nothing to say it may be admitted, and a turn is
 * taken once: either is refused as unavailable, never admitted. Never throws.
 */
export async function admitDeferred(req: Request, res: Response, identity: string): Promise<boolean> {
  const turn = routeTurns.get(req);
  if (!turn) return res.headersSent ? false : unavailable(res);
  routeTurns.delete(req);
  try {
    return await turn(res, identity);
  } catch {
    return res.headersSent ? false : unavailable(res);
  }
}
