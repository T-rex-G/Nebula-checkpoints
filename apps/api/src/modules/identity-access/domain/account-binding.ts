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
 * else and a copy of the table opens no session.
 */
import { createHash, randomBytes } from 'node:crypto';
import { hashJson } from '../../../platform/values/stable-hash.ts';
import type { ProviderSubject } from './account-identity.ts';

/* The identity provider an account signs in with. One for now: Clerk. */
export const ACCOUNT_PROVIDER = 'clerk';

/* A Clerk user id and session id, as Clerk writes them. Nothing else is taken for either. */
export const ACCOUNT_SUBJECT = /^user_[A-Za-z0-9]{1,64}$/;
export const ACCOUNT_PROVIDER_SESSION = /^sess_[A-Za-z0-9]{1,64}$/;

/* A session value as the browser holds it: 32 random bytes, base64url. */
export const ACCOUNT_SESSION_VALUE = /^[A-Za-z0-9_-]{43}$/;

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

export function newAccountSessionValue(): string {
  return randomBytes(32).toString('base64url');
}

/* The digest the database keeps of a session value; null for anything that is not one. */
export function accountSessionHash(value: unknown): string | null {
  if (typeof value !== 'string' || !ACCOUNT_SESSION_VALUE.test(value)) return null;
  return createHash('sha256').update(`nv-account-session/v1\u001f${value}`, 'utf8').digest('hex');
}
