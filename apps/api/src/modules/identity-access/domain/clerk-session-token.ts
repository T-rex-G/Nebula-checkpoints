/*
 * A Clerk session token, verified without asking anybody.
 *
 * The token is a JWT the identity provider signs with its instance's private
 * key. It is verified here against the instance's public keys, which the
 * deployment configures as the instance's JSON Web Key Set: nothing is
 * fetched while a request waits, so a slow or unreachable provider never
 * holds a request, and no request can make the server fetch anything.
 *
 *   - The algorithm is RS256 and nothing else. A header that names another,
 *     carries its own key or a URL for one, or names a critical extension is
 *     refused before any key is touched.
 *   - The key is the one the header's kid names, among the configured keys.
 *     A key set holds the current key and, while the provider rotates, the
 *     next or the last one too; a kid that is not configured is refused,
 *     never looked up. A key is RSA of at least 2048 bits, of any size above.
 *   - The issuer is the instance's own Frontend API URL, exactly. The
 *     authorized party (azp) is required and must be one of the deployment's
 *     own origins: a token minted for another site is not accepted here.
 *   - The token is inside its lifetime, with a few seconds' allowance for
 *     the two clocks, and its lifetime is short: a token that claims to live
 *     longer than the bound was not issued as a session token.
 *   - Every segment is in its one canonical spelling, so a token is a single
 *     string and spending it once spends it (a second spelling of the same
 *     signature would otherwise pass as a new token).
 *   - It is a session token and no other kind (RFC 8725, explicit typing):
 *     its header is typed JWT or not at all, it says it is version 2 of the
 *     session token, and it carries no audience, client or scope, as access
 *     tokens do. A JWT template's token has no session, so is refused too.
 *   - It names a user and a session. A session still pending a step at the
 *     provider is not signed in. A session one person acts in as another
 *     (an actor claim) is refused: an operator acting as somebody is a
 *     decision made here, recorded here, and not by a sign-in.
 *
 * A token that passes is still not a session: the store spends it once
 * (../persistence/account-sessions.ts), so a token copied in transit is no
 * use the second time.
 */
import { createHash, createPublicKey, verify, type JsonWebKey, type KeyObject } from 'node:crypto';
import { ACCOUNT_PROVIDER_SESSION, ACCOUNT_SUBJECT, type AccountSignIn } from './account-binding.ts';

export const CLERK_TOKEN_ALGORITHM = 'RS256';
/* The session token's own version claim (v). JWT templates cannot carry it, nor sid. */
export const CLERK_SESSION_TOKEN_VERSION = 2;
/* How far the two clocks may disagree, in seconds. */
export const CLERK_CLOCK_SKEW_SECONDS = 5;
/* The longest a session token may claim to live. Clerk's are a minute; a template that issues longer ones is not a session token. */
export const CLERK_TOKEN_MAX_LIFETIME_SECONDS = 300;
/* The longest token accepted at all, so a request cannot make the server parse a large one. */
const MAX_TOKEN_LENGTH = 8192;
const MIN_RSA_BITS = 2048;
const SEGMENT = /^[A-Za-z0-9_-]+$/;

/* Why a token was refused, for the record; the person is told only that the sign-in did not verify. */
export type ClerkTokenRefusal =
  | 'malformed' | 'algorithm' | 'header' | 'unknown-key' | 'signature' | 'issuer' | 'authorized-party'
  | 'expired' | 'not-yet-valid' | 'lifetime' | 'subject' | 'session' | 'status' | 'actor' | 'token-class';

export class ClerkTokenError extends Error {
  override readonly name = 'ClerkTokenError';
  readonly reason: ClerkTokenRefusal;
  readonly code = 'ACCOUNT_TOKEN_INVALID';
  readonly status = 401;

  constructor(reason: ClerkTokenRefusal) {
    super('The sign-in could not be verified. Sign in again.');
    this.reason = reason;
  }
}

export interface ClerkVerifierOptions {
  /* The instance's Frontend API URL, as the token's iss names it: https://<instance>.clerk.accounts.dev for a development instance. */
  readonly issuer: string;
  /* The origins a token may have been minted for: the deployment's own. */
  readonly authorizedParties: readonly string[];
  /* The instance's JSON Web Key Set, as its /.well-known/jwks.json serves it. */
  readonly keys: unknown;
  /* The clock, in epoch seconds; the system's unless a test names one. */
  readonly now?: () => number;
}

export interface VerifiedClerkToken extends AccountSignIn {
  readonly issuedAt: number;
  readonly authorizedParty: string;
}

function decodeJson(segment: string): Record<string, unknown> {
  if (!SEGMENT.test(segment)) throw new ClerkTokenError('malformed');
  let value: unknown;
  try { value = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')); } catch { throw new ClerkTokenError('malformed'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new ClerkTokenError('malformed');
  return value as Record<string, unknown>;
}

const whole = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value > 0;

/* An origin as a browser sends it: scheme, host and port, nothing after. */
export function canonicalOrigin(value: unknown): string | null {
  try {
    const url = new URL(String(value));
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    if (url.username || url.password || url.pathname !== '/' || url.search || url.hash) return null;
    return url.origin;
  } catch { return null; }
}

/*
 * The configured key set as keys by kid. Refuses anything that is not a set
 * of RSA signing keys for RS256 of at least 2048 bits, each with its own kid.
 */
export function clerkKeyset(source: unknown): ReadonlyMap<string, KeyObject> {
  let parsed = source;
  if (typeof source === 'string') {
    try { parsed = JSON.parse(source); } catch { throw new TypeError('The identity provider\'s key set is JSON'); }
  }
  const list = parsed && typeof parsed === 'object' ? (parsed as { readonly keys?: unknown }).keys : undefined;
  if (!Array.isArray(list) || list.length === 0 || list.length > 8) throw new TypeError('The identity provider\'s key set holds one to eight keys');
  const keys = new Map<string, KeyObject>();
  for (const entry of list) {
    const jwk = entry as Record<string, unknown>;
    const kid = jwk && jwk.kid;
    if (typeof kid !== 'string' || !/^[A-Za-z0-9_.-]{1,128}$/.test(kid)) throw new TypeError('Every key of the set has a kid');
    if (keys.has(kid)) throw new TypeError(`The key set names ${kid} twice`);
    if (jwk.kty !== 'RSA') throw new TypeError(`Key ${kid} is not an RSA key`);
    if (jwk.alg !== undefined && jwk.alg !== CLERK_TOKEN_ALGORITHM) throw new TypeError(`Key ${kid} is not for ${CLERK_TOKEN_ALGORITHM}`);
    if (jwk.use !== undefined && jwk.use !== 'sig') throw new TypeError(`Key ${kid} is not a signing key`);
    if ('d' in jwk || 'p' in jwk || 'q' in jwk) throw new TypeError(`Key ${kid} is a private key; the server is given public keys only`);
    let key: KeyObject;
    const material: JsonWebKey = { kty: 'RSA', n: String(jwk.n), e: String(jwk.e) };
    try { key = createPublicKey({ key: material, format: 'jwk' }); } catch { throw new TypeError(`Key ${kid} is not a usable RSA public key`); }
    const bits = Number(key.asymmetricKeyDetails?.modulusLength);
    if (!(bits >= MIN_RSA_BITS)) throw new TypeError(`Key ${kid} is ${bits} bits; at least ${MIN_RSA_BITS} are required`);
    keys.set(kid, key);
  }
  return keys;
}

/*
 * A key's RFC 7638 thumbprint: SHA-256 over its required members in
 * lexicographic order, taken from the key itself so that how it was spelled
 * (member order, metadata, a leading zero byte) cannot change it. Keys are
 * compared by this, never by kid alone: the same kid with other material is
 * another key.
 */
export function clerkKeyThumbprint(key: KeyObject): string {
  const { e, kty, n } = key.export({ format: 'jwk' });
  return createHash('sha256').update(JSON.stringify({ e, kty, n })).digest('base64url');
}

/* A key the deployment trusts, as the operator's monitor compares it with what the provider serves: public metadata only. */
export interface ClerkTrustedKey {
  readonly kid: string;
  readonly thumbprint: string;
}

export function createClerkTokenVerifier(options: ClerkVerifierOptions) {
  const issuer = String(options.issuer || '');
  let issuerUrl: URL;
  try { issuerUrl = new URL(issuer); } catch { throw new TypeError('The identity provider\'s issuer is a URL'); }
  if (issuerUrl.protocol !== 'https:' || issuerUrl.origin !== issuer) throw new TypeError('The identity provider\'s issuer is an https origin, as the token names it');
  const authority = issuerUrl.host.toLowerCase();
  const parties = new Set<string>();
  for (const party of options.authorizedParties || []) {
    const origin = canonicalOrigin(party);
    if (!origin) throw new TypeError(`An authorized party is an origin: ${String(party)}`);
    parties.add(origin);
  }
  if (parties.size === 0) throw new TypeError('At least one authorized party is named: the deployment\'s own origin');
  const keys = clerkKeyset(options.keys);
  const now = options.now || (() => Math.floor(Date.now() / 1000));

  function verifyToken(token: unknown): VerifiedClerkToken {
    if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_LENGTH) throw new ClerkTokenError('malformed');
    const parts = token.split('.');
    /*
     * Each segment spelled exactly as its bytes encode: base64url can leave a
     * few bits of a segment's last character unused, so one signature can be
     * written several ways. Accepting only the one spelling keeps a token one
     * string, which the single-use guard depends on.
     */
    if (parts.length !== 3 || !parts.every(part => SEGMENT.test(part) && Buffer.from(part, 'base64url').toString('base64url') === part)) {
      throw new ClerkTokenError('malformed');
    }
    const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];
    const header = decodeJson(headerPart);
    if (header.alg !== CLERK_TOKEN_ALGORITHM) throw new ClerkTokenError('algorithm');
    if (header.typ !== undefined && header.typ !== 'JWT') throw new ClerkTokenError('header');
    if ('crit' in header || 'jku' in header || 'jwk' in header || 'x5u' in header || 'x5c' in header) throw new ClerkTokenError('header');
    const key = typeof header.kid === 'string' ? keys.get(header.kid) : undefined;
    if (!key) throw new ClerkTokenError('unknown-key');
    const signed = verify('sha256', Buffer.from(`${headerPart}.${payloadPart}`, 'ascii'), key, Buffer.from(signaturePart, 'base64url'));
    if (!signed) throw new ClerkTokenError('signature');

    const claims = decodeJson(payloadPart);
    if (claims.iss !== issuer) throw new ClerkTokenError('issuer');
    const party = typeof claims.azp === 'string' ? canonicalOrigin(claims.azp) : null;
    if (!party || party !== claims.azp || !parties.has(party)) throw new ClerkTokenError('authorized-party');
    const { exp, nbf, iat } = claims;
    if (!whole(exp) || !whole(iat)) throw new ClerkTokenError('malformed');
    const notBefore = nbf === undefined ? iat : nbf;
    if (!whole(notBefore)) throw new ClerkTokenError('malformed');
    const at = now();
    if (exp <= at - CLERK_CLOCK_SKEW_SECONDS) throw new ClerkTokenError('expired');
    if (notBefore > at + CLERK_CLOCK_SKEW_SECONDS || iat > at + CLERK_CLOCK_SKEW_SECONDS) throw new ClerkTokenError('not-yet-valid');
    if (exp <= iat || exp - iat > CLERK_TOKEN_MAX_LIFETIME_SECONDS) throw new ClerkTokenError('lifetime');
    if (typeof claims.sub !== 'string' || !ACCOUNT_SUBJECT.test(claims.sub)) throw new ClerkTokenError('subject');
    if (typeof claims.sid !== 'string' || !ACCOUNT_PROVIDER_SESSION.test(claims.sid)) throw new ClerkTokenError('session');
    if (claims.sts !== undefined && claims.sts !== 'active') throw new ClerkTokenError('status');
    if (claims.act !== undefined) throw new ClerkTokenError('actor');
    /* The instance signs other kinds of token with the same key: only a session token of version 2 is one, and nothing addressed to an audience or a client is. */
    if (claims.v !== CLERK_SESSION_TOKEN_VERSION || 'aud' in claims || 'client_id' in claims || 'scope' in claims) throw new ClerkTokenError('token-class');
    return { authority, subject: claims.sub, providerSession: claims.sid, tokenExpiresAt: exp, issuedAt: iat, authorizedParty: party };
  }

  /* The trust set by kid and thumbprint, in kid order: what this deployment accepts tokens under, with no key material. */
  const trustSet: readonly ClerkTrustedKey[] = Object.freeze([...keys.entries()]
    .map(([kid, key]) => Object.freeze({ kid, thumbprint: clerkKeyThumbprint(key) }))
    .sort((a, b) => (a.kid < b.kid ? -1 : a.kid > b.kid ? 1 : 0)));

  return Object.freeze({ verify: verifyToken, authority, issuer, keyIds: Object.freeze([...keys.keys()]), trustSet });
}

export type ClerkTokenVerifier = ReturnType<typeof createClerkTokenVerifier>;
