import { hkdfSync } from 'node:crypto';

/*
 * One configured SESSION_SECRET backs every keyed construction in the server,
 * and no two of them share a key.
 *
 * They once did: the raw secret, or its SHA-256 digest, was the key of a cipher
 * and of several MACs at once. Nothing was exploitable, because each message
 * had a shape of its own, but that safety was an unwritten invariant that the
 * next keyed construction would have inherited with no reason to notice.
 *
 * HKDF-SHA256 turns that invariant into structure. Each purpose derives its own
 * key from the same input secret through a distinct `info` label, so keys for
 * different purposes are independent and a value produced under one cannot be
 * verified under another, whatever the message shapes later become.
 *
 * The salt is a fixed application label rather than a random value. HKDF
 * tolerates a non-secret fixed salt when the input keying material is itself
 * high-entropy, which production enforces at 32 bytes minimum, and a stored
 * random salt would have to be distributed to every process that must derive
 * the same keys.
 */
export const HKDF_SALT = 'nebulaverse-x/hkdf/v1';
export const DERIVED_KEY_BYTES = 32;

export const KEY_PURPOSES = Object.freeze({
  RATE_LIMIT_IDENTITY: 'rate-limit-identity-hmac',
  /*
   * The cookie a browser holds after it presented a staging access
   * credential (ADR-103): a MAC over the key id, the cookie's expiry and the
   * credential's digest, so removing the entry or letting it expire ends
   * every cookie it unlocked. Its own label because nothing else this server
   * signs may pass for it.
   */
  STAGING_ACCESS_COOKIE: 'staging-access-cookie-hmac',
  /*
   * The tag an account session value carries (A1): a MAC over the value's
   * lineage and nonce, so the rate limit can tell a value this server issued
   * from one it did not before asking the database anything. It vouches for
   * where a value came from, not that its session is still live -- that is
   * the database's to say -- and nothing else this server signs may pass for
   * it.
   */
  ACCOUNT_SESSION_VALUE_TAG: 'account-session-value-tag-hmac'
} as const);

export type KeyPurpose = (typeof KEY_PURPOSES)[keyof typeof KEY_PURPOSES];

const PURPOSE_LABELS: readonly string[] = Object.freeze(Object.values(KEY_PURPOSES));

function assertPurpose(purpose: unknown): KeyPurpose {
  if (typeof purpose !== 'string' || !PURPOSE_LABELS.includes(purpose)) {
    throw new TypeError(`Unknown key derivation purpose: ${String(purpose)}`);
  }
  return purpose as KeyPurpose;
}

function assertSecret(secret: unknown): string {
  const value = typeof secret === 'string' ? secret : '';
  if (!value) throw new TypeError('Key derivation requires a non-empty secret');
  return value;
}

/* Raw bytes, for createHmac to take as they are: made a string, distinct keys would collapse onto the same replacement characters. */
export function deriveKey(secret: unknown, purpose: unknown, length: number = DERIVED_KEY_BYTES): Buffer {
  const input = assertSecret(secret);
  const label = assertPurpose(purpose);
  if (!Number.isInteger(length) || length < 16 || length > 64) {
    throw new TypeError('Derived key length must be between 16 and 64 bytes');
  }
  return Buffer.from(hkdfSync('sha256', input, HKDF_SALT, `nebulaverse-x/${label}`, length));
}
