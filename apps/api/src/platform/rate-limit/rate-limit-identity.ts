import { createHmac } from 'node:crypto';
import { rateLimitNetwork } from './rate-limit-network.ts';

/*
 * The keys the rate limits count under.
 *
 * A request that names nobody the server can vouch for is counted against its
 * address -- the network it belongs to (rate-limit-network.ts), so that neither
 * a second spelling of an IPv4 address nor another address of the same IPv6 /64
 * is a second allowance. Nothing it says about itself is read: a cookie or a
 * header a caller may vary would be a fresh allowance for each variation.
 *
 * An account is counted as its principal, which only the database can vouch
 * for: the admission step validates the session and passes the principal it
 * found (http/pipeline/rate-admission.ts). The other kinds name the other
 * things a limit is kept for -- a verified provider subject's sign-ins, a
 * logical session's sign-outs, a network's aggregate, a presented credential's
 * local bucket -- and are made by rateLimitKey, through the same keyed digest.
 *
 * Keys are HMACs under a purpose-derived key rather than the identifiers
 * themselves, so the counter holds no address, session or principal id, and a
 * value taken from one namespace cannot be replayed into another.
 */

export const IDENTITY_KINDS = Object.freeze({
  ADDRESS: 'address',
  UNATTRIBUTED: 'unattributed',
  PRINCIPAL: 'principal',
  SUBJECT: 'subject',
  LINEAGE: 'lineage',
  NETWORK: 'network',
  CREDENTIAL: 'credential'
} as const);

export type IdentityKind = (typeof IDENTITY_KINDS)[keyof typeof IDENTITY_KINDS];

export const MAX_IDENTITY_BYTES = 512;
const DIGEST_CHARS = 32;

/* A part is only usable as identity if it is text, and a bounded one. */
function stableText(value: unknown): string {
  if (typeof value !== 'string') return '';
  const text = value.trim();
  if (!text || Buffer.byteLength(text, 'utf8') > MAX_IDENTITY_BYTES) return '';
  return text;
}

/*
 * Parts are length-prefixed before hashing so that no arrangement of one
 * identity's fields can produce another's message -- a subject containing the
 * separator would otherwise be able to impersonate an authority and subject
 * pair. The kind is part of the message, so two kinds never share a key.
 */
function identityMessage(kind: IdentityKind, parts: readonly string[]): string {
  return [kind, ...parts].map(part => `${Buffer.byteLength(part, 'utf8')}:${part}`).join('|');
}

function keyed(kind: IdentityKind, parts: readonly string[], hmacKey: unknown, namespace: unknown): string {
  if (!Buffer.isBuffer(hmacKey) && typeof hmacKey !== 'string') {
    throw new TypeError('Rate limit identity requires a derived HMAC key');
  }
  const scope = stableText(namespace);
  if (!scope) throw new TypeError('Rate limit identity requires a namespace');
  const digest = createHmac('sha256', hmacKey)
    .update(identityMessage(kind, parts), 'utf8')
    .digest('base64url')
    .slice(0, DIGEST_CHARS);
  return `${scope}:${kind}:${digest}`;
}

export interface RateLimitIdentityInput {
  readonly address?: unknown;
  readonly hmacKey: unknown;
  readonly namespace?: unknown;
}

/*
 * The bucket of a request counted as its network. Express populates req.ip
 * from the trusted hop, so a request without one is a socket with no remote
 * address: those share a single bucket, because a request nobody can place
 * must not get a private allowance.
 */
export function rateLimitIdentity({ address, hmacKey, namespace = 'api' }: RateLimitIdentityInput): { key: string; kind: IdentityKind } {
  const { network } = rateLimitNetwork(address);
  const kind = network ? IDENTITY_KINDS.ADDRESS : IDENTITY_KINDS.UNATTRIBUTED;
  return { key: keyed(kind, network ? [network] : [], hmacKey, namespace), kind };
}

/*
 * The key of any other kind. Every part must be usable text -- a principal
 * id, a provider and subject a verified token named, a lineage, a network --
 * because a key made of nothing would be one bucket shared by everything that
 * failed to name itself.
 */
export function rateLimitKey({ kind, parts, hmacKey, namespace = 'api' }: {
  readonly kind: IdentityKind; readonly parts: readonly unknown[]; readonly hmacKey: unknown; readonly namespace?: unknown;
}): string {
  if (!Object.values(IDENTITY_KINDS).includes(kind)) throw new TypeError('Rate limit identity requires a known kind');
  const texts = parts.map(stableText);
  if (!texts.length || texts.some(text => !text)) throw new TypeError(`A ${kind} rate limit identity names every part`);
  return keyed(kind, texts, hmacKey, namespace);
}
