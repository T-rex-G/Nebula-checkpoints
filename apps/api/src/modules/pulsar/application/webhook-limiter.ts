/*
 * How many webhook deliveries one sender may make to one hook: 120 a minute;
 * and all the senders of one network, to every hook, 1,200 (ADR-105).
 *
 * The same two-layer shape as the API limiter, and the same reason for it: the
 * shared counter makes a hundred and twenty mean a hundred and twenty rather
 * than that many per instance, and the local bucket in front of it means a
 * sender being throttled costs no queries.
 *
 * This limiter keys on the address and the hook rather than on a session --
 * a provider delivering a webhook has no session -- so the identity is the
 * address the trusted hop reported, read as an address (an IPv4 sender is one
 * sender however its socket spelled it) and kept whole, so the provider's
 * delivery hosts each keep the allowance they always had. The keys the
 * counter holds are keyed digests: an unkeyed digest of an address is the
 * address to anyone who can count to four billion.
 *
 * An address is one of the 2^64 an IPv6 /64 holds, and every one of them is a
 * fresh sender to the hook limit, so the senders of one network are counted
 * together too, across every hook, in the same statement: ten senders' worth.
 * Only deliveries their own sender's limit admitted are counted there.
 *
 * Its window rule is not the API limiter's. This one reopens once sixty
 * seconds have passed; that one reopens once MORE than sixty seconds have.
 * The difference is one millisecond a minute and exists only because both were
 * written by hand, but preserving each is cheaper than explaining an
 * unreproducible 429 to whoever hits the boundary.
 */
import { IDENTITY_KINDS, rateLimitKey } from '../../../platform/rate-limit/rate-limit-identity.ts';
import { rateLimitNetwork } from '../../../platform/rate-limit/rate-limit-network.ts';
import type { AdmissionCountRequest, AdmissionVerdict } from '../../../platform/rate-limit/rate-limit-store.ts';

export const WEBHOOK_RATE_WINDOW_MS = 60000;
export const WEBHOOK_RATE_LIMIT = 120;
export const WEBHOOK_NETWORK_LIMIT = 10 * WEBHOOK_RATE_LIMIT;
/* The local bucket refuses outright past the limit and thirty more. */
const LOCAL_EXCESS = 30;
/*
 * Past this many buckets, those two windows old are swept -- no sooner than one of them can be, so a flood of fresh
 * senders does not pay for a sweep per delivery. Past the hard ceiling the oldest go too, down to nine tenths of it:
 * memory is bounded whatever is sent, and with a shared counter a sender forgotten here is only asked about again.
 */
const BUCKET_SWEEP_SIZE = 2000;
const BUCKET_STALE_MS = 120000;
const BUCKET_CEILING = 20000;

export interface WebhookCounter {
  countAdmission(request: AdmissionCountRequest): Promise<AdmissionVerdict>;
}

export interface WebhookLimiterDeps {
  /* The shared counter, or null where this process is the only counter there is. */
  readonly counter: () => WebhookCounter | null;
  /* The rate limit's own derived key: every key here is a digest under it. */
  readonly hmacKey: Buffer;
  readonly now?: () => number;
}

interface Bucket { startedAt: number; count: number; refusedUntil: number }

export function createWebhookLimiter(deps: WebhookLimiterDeps) {
  const now = deps.now || (() => Date.now());
  const buckets = new Map<string, Bucket>();
  const networks = new Map<string, Bucket>();
  /* For each map, the earliest moment one of its buckets can be two windows old. */
  const sweepable = new Map<Map<string, Bucket>, number>();

  function sweep(map: Map<string, Bucket>, at: number): void {
    if (map.size > BUCKET_SWEEP_SIZE && at >= (sweepable.get(map) ?? 0)) {
      let oldest = Infinity;
      for (const [k, value] of map) {
        if (at - value.startedAt >= BUCKET_STALE_MS) map.delete(k);
        else oldest = Math.min(oldest, value.startedAt);
      }
      sweepable.set(map, oldest + BUCKET_STALE_MS);
    }
    if (map.size > BUCKET_CEILING) {
      for (const k of map.keys()) { if (map.size <= BUCKET_CEILING * 0.9) break; map.delete(k); }
    }
  }
  const keyOf = (kind: typeof IDENTITY_KINDS.ADDRESS | typeof IDENTITY_KINDS.NETWORK, parts: readonly string[]) =>
    rateLimitKey({ kind, parts, hmacKey: deps.hmacKey, namespace: 'webhook' });

  function bucketIn(map: Map<string, Bucket>, key: string, at: number): Bucket {
    let bucket = map.get(key);
    if (!bucket || at - bucket.startedAt >= WEBHOOK_RATE_WINDOW_MS) bucket = { startedAt: at, count: 0, refusedUntil: 0 };
    map.set(key, bucket);
    return bucket;
  }

  async function allowWebhookRequest(req: { readonly ip?: unknown }, hookId: string): Promise<boolean> {
    const at = now();
    const { host, network } = rateLimitNetwork(req.ip);
    const key = keyOf(IDENTITY_KINDS.ADDRESS, [host || 'unattributed', String(hookId)]);
    const aggregateKey = keyOf(IDENTITY_KINDS.NETWORK, [network || 'unattributed']);
    const bucket = bucketIn(buckets, key, at);
    const shared = bucketIn(networks, aggregateKey, at);
    bucket.count += 1;
    sweep(buckets, at);
    sweep(networks, at);

    if (bucket.refusedUntil > at || shared.refusedUntil > at) return false;
    if (bucket.count > WEBHOOK_RATE_LIMIT + LOCAL_EXCESS) {
      bucket.refusedUntil = bucket.startedAt + WEBHOOK_RATE_WINDOW_MS;
      return false;
    }

    const store = deps.counter();
    if (!store) {
      if (bucket.count > WEBHOOK_RATE_LIMIT) return false;
      shared.count += 1;
      return shared.count <= WEBHOOK_NETWORK_LIMIT;
    }

    let verdict: AdmissionVerdict;
    try {
      verdict = await store.countAdmission({
        namespace: 'webhook', key, aggregateKey, windowMs: WEBHOOK_RATE_WINDOW_MS, limit: WEBHOOK_RATE_LIMIT,
        aggregateLimit: WEBHOOK_NETWORK_LIMIT, inclusiveReset: true
      });
    } catch {
      /* Unanswerable is not permission. The caller turns a false into a 429,
         which is the safe reading for a sender that can retry. */
      return false;
    }
    if (verdict.allowed) return true;
    const until = now() + verdict.retryAfterMs;
    if (verdict.refusedBy === 'aggregate') shared.refusedUntil = until;
    else bucket.refusedUntil = until;
    return false;
  }

  /* How many senders it is tracking: the sweep keeps this bounded. */
  const tracked = (): number => buckets.size;

  return { allowWebhookRequest, tracked };
}

export type WebhookLimiter = ReturnType<typeof createWebhookLimiter>;
