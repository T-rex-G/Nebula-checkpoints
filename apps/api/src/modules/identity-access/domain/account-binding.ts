/*
 * How a person's account with the identity provider is bound to a principal
 * of the directory (034), and how its session is written down.
 *
 * The provider's subject is the key. It is immutable at the provider and is
 * never reassigned, so the directory binds it once and reads nothing else to
 * decide who a sign-in is: not a username, not an address, verified or not.
 * The provider is named, and its authority is the host that issued the token,
 * so two identity provider instances never share a subject.
 *
 * The browser holds a random session value. The database keeps only its
 * digest, under a domain of its own, so a value is never a key of anything
 * else and a copy of the table opens no session. A value names the lineage
 * of its logical session in the open, before its secret (037): the lineage
 * finds the session to sign out with any value it was ever confirmed under,
 * and opens nothing.
 *
 * A value the server issues carries a tag of its own (A1): its secret is
 * sixteen random bytes and the first sixteen bytes of a MAC over the lineage
 * and those bytes, under a key derived for nothing else. It reads exactly as
 * before -- 32 bytes, base64url -- and the database keeps its digest as
 * before. The tag lets the server tell a value it issued from one it did not
 * without reading anything, which is what the rate limit needs before it asks
 * the database whose session a value is. It says where a value came from, not
 * that its session lives: only the database says that.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { hashJson } from '../../../platform/values/stable-hash.ts';
import { SHA256_HEX } from '../../../../../../packages/contracts/src/ids.ts';
import type { ProviderSubject } from './account-identity.ts';

/* The identity provider an account signs in with. One for now: Clerk. */
export const ACCOUNT_PROVIDER = 'clerk';

/* A Clerk user id and session id, as Clerk writes them. Nothing else is taken for either. */
export const ACCOUNT_SUBJECT = /^user_[A-Za-z0-9]{1,64}$/;
export const ACCOUNT_PROVIDER_SESSION = /^sess_[A-Za-z0-9]{1,64}$/;

/*
 * A session value as the browser holds it: its logical session's lineage (32
 * random bytes, lower-case hex), a full stop, and a secret of its own (32
 * random bytes, base64url). A release before lineage wrote the secret alone;
 * such a value is still read, and has no lineage.
 */
export const ACCOUNT_SESSION_VALUE = /^(?:[0-9a-f]{64}\.)?[A-Za-z0-9_-]{43}$/;
export const ACCOUNT_SESSION_LINEAGE = SHA256_HEX;
const LINEAGE_OF_VALUE = /^([0-9a-f]{64})\.[A-Za-z0-9_-]{43}$/;

/* A verified sign-in: who the provider says it is, the provider's session it came from, and when the token stops. */
export interface AccountSignIn {
  readonly authority: string;
  readonly subject: string;
  readonly providerSession: string;
  /* When the token itself expires, in epoch seconds. */
  readonly tokenExpiresAt: number;
  /* When the provider issued the token, in epoch seconds: a token issued before its provider session was signed out here opens nothing. */
  readonly issuedAt?: number;
}

/* The directory's subject for an account: its connection is the account itself. */
export function accountSubject(signIn: Pick<AccountSignIn, 'authority' | 'subject'>): ProviderSubject {
  if (!ACCOUNT_SUBJECT.test(String(signIn && signIn.subject))) throw new TypeError('An account subject is a Clerk user id');
  const authority = String(signIn.authority || '');
  if (!authority || authority.length > 255) throw new TypeError('An account names the host that issued it');
  return { provider: ACCOUNT_PROVIDER, authority, subject: signIn.subject, login: signIn.subject, connection: `account:${signIn.subject}` };
}

/*
 * The scope key an account's kept state is issued under, derived from the
 * provider's own ids and nothing a person can change. A key of its own
 * domain: no GitHub key and no earlier release's key is ever equal to it.
 */
export function accountScopeKey(signIn: Pick<AccountSignIn, 'authority' | 'subject'>): string {
  const subject = accountSubject(signIn);
  return hashJson({ domain: 'nv-account-scope/v1', provider: subject.provider, authority: subject.authority, subject: subject.subject });
}

/*
 * Where accounts sign in with the identity provider they are the only
 * sign-in: a GitHub sign-in -- a token, GitHub's OAuth app, the GitHub App --
 * is refused before GitHub is asked anything, and no GitHub session is read.
 */
export function githubSignInClosedRefusal(): Error {
  return Object.assign(new Error('GitHub sign-in is not offered here. Sign in with your account.'), {
    status: 403, code: 'LEGACY_SIGN_IN_CLOSED', providerChanged: false,
    safeState: 'Nothing was signed in, and GitHub was not asked.', nextAction: 'Sign in with your account at /account.'
  });
}

/* A new logical session's lineage. */
export function newAccountSessionLineage(): string {
  return randomBytes(32).toString('hex');
}

const VALUE_NONCE_BYTES = 16;
const VALUE_TAG_BYTES = 16;
const VALUE_TAG_KEY_BYTES = 32;

function requireTagKey(tagKey: unknown): Buffer {
  if (!Buffer.isBuffer(tagKey) || tagKey.length < VALUE_TAG_KEY_BYTES) throw new TypeError('A session value is tagged under a derived key');
  return tagKey;
}

function valueTag(tagKey: Buffer, lineage: string, nonce: Buffer): Buffer {
  return createHmac('sha256', tagKey).update(`nv-account-session-value/v1\u001f${lineage}\u001f`, 'utf8').update(nonce).digest().subarray(0, VALUE_TAG_BYTES);
}

/* A new value of the logical session the lineage names: tagged where the server holds its tag key, random otherwise. */
export function newAccountSessionValue(lineage: string, tagKey?: Buffer): string {
  if (!ACCOUNT_SESSION_LINEAGE.test(lineage)) throw new TypeError('A session value names its session\'s lineage');
  if (tagKey === undefined) return `${lineage}.${randomBytes(32).toString('base64url')}`;
  const nonce = randomBytes(VALUE_NONCE_BYTES);
  return `${lineage}.${Buffer.concat([nonce, valueTag(requireTagKey(tagKey), lineage, nonce)]).toString('base64url')}`;
}

/*
 * Whether this server issued the value, by its tag alone. False for anything
 * else: an untagged value (one issued before tags, or invented), a value of
 * another key, a value without lineage, and a second spelling of an issued
 * one -- base64url leaves spare bits in its last character, and a spelling the
 * server did not write is not a value it issued.
 */
export function accountSessionValueIssued(value: unknown, tagKey: Buffer): boolean {
  const key = requireTagKey(tagKey);
  if (typeof value !== 'string') return false;
  const lineage = LINEAGE_OF_VALUE.exec(value)?.[1];
  if (!lineage) return false;
  const secret = value.slice(lineage.length + 1);
  const raw = Buffer.from(secret, 'base64url');
  if (raw.length !== VALUE_NONCE_BYTES + VALUE_TAG_BYTES || raw.toString('base64url') !== secret) return false;
  return timingSafeEqual(raw.subarray(VALUE_NONCE_BYTES), valueTag(key, lineage, raw.subarray(0, VALUE_NONCE_BYTES)));
}

/* The lineage a session value names; null for a value written before lineage, and for anything that is not a value. */
export function accountSessionLineage(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const named = LINEAGE_OF_VALUE.exec(value);
  return named ? named[1] ?? null : null;
}

/* The digest the database keeps of a session value; null for anything that is not one. */
export function accountSessionHash(value: unknown): string | null {
  if (typeof value !== 'string' || !ACCOUNT_SESSION_VALUE.test(value)) return null;
  return createHash('sha256').update(`nv-account-session/v1\u001f${value}`, 'utf8').digest('hex');
}
