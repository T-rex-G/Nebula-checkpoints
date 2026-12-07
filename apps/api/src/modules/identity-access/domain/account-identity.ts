/*
 * Who a signed-in account is, as the server names it, and which accounts it
 * serves.
 *
 * An account carries the key of the scope that owns what it keeps. The key is
 * given to it when it signs in and is never worked out from a login: a login
 * is a name an account holds for a while, and another account may hold it
 * next. Where a database keeps the identity directory, the key is the scope
 * the directory bound to the account's principal. Without one, it is the key
 * derived from what the provider says the account is and a rename does not
 * change: the provider's own account id, or for a GitHub App connection the
 * installation and the person who authorized it.
 *
 * A GitHub account that carries no key has no identity here, and nothing is
 * read or kept for it. The digests an earlier release computed from names are
 * kept to find history that is held (legacyNameKeys), where they open
 * nothing, and to read an account of a retired provider, which nobody can
 * sign in with again.
 *
 * Only GitHub accounts on github.com are served. A session can still hold an
 * account of another kind, written before that was so; it keeps the account
 * for retention and cleanup, and a request cannot act through it.
 */
import { IDENTITY_KEY } from '../../../../../../packages/contracts/src/ids.ts';
import type { Fields } from '../../../platform/values/fields.ts';
import { hashJson } from '../../../platform/values/stable-hash.ts';

/* The parts of an account these rules read. Every one may be missing on an account an old cookie carries. */
export interface AccountLike {
  readonly provider?: unknown;
  readonly baseUrl?: unknown;
  readonly login?: unknown;
  readonly identityKey?: unknown;
  readonly authMethod?: unknown;
  readonly installationId?: unknown;
  readonly installationAccountId?: unknown;
  readonly authorizedByLogin?: unknown;
  readonly authorizedById?: unknown;
  readonly providerAccountId?: unknown;
  /* Given by the identity directory at sign-in, where a database keeps one. */
  readonly principalId?: unknown;
  readonly sessionEpoch?: unknown;
}

type Account = AccountLike | null | undefined;

/*
 * The scope key an account carries, or a refusal: a GitHub account without one
 * is signed in as nobody.
 *
 * An account of a retired provider is the one exception. Nobody can sign in
 * with one any more, so its name cannot change hands here; a session may still
 * hold one written before keys were kept, and it is read by the digest that
 * session was written under, so that it can be listed, cleaned up and removed.
 * No request acts through it.
 */
export function identityKey(account: Account): string {
  const key = String(account && account.identityKey || '');
  if (IDENTITY_KEY.test(key)) return key;
  if (account && account.provider !== undefined && account.provider !== 'github') {
    return hashJson({ provider: account.provider, baseUrl: account.baseUrl || '', login: account.login || '' });
  }
  throw Object.assign(new Error('This sign-in is no longer current. Sign in again.'), { status: 401, code: 'IDENTITY_UNBOUND' });
}

/* Whether an account carries a scope key at all. */
export function carriesIdentity(account: Account): boolean {
  return IDENTITY_KEY.test(String(account && account.identityKey || ''));
}

/*
 * The digests an earlier release computed from an account's names. They are
 * read only to find history held under them, so an operator can see who now
 * signs in under the name; an account is never keyed by one.
 */
export function legacyNameKeys(account: Account): string[] {
  const login = String(account && account.login || '');
  if (!login) return [];
  const base = { provider: account && account.provider || 'github', baseUrl: account && account.baseUrl || '', login };
  if (account && account.authMethod === 'github-app') {
    return [hashJson({
      ...base,
      authMethod: 'github-app',
      installationId: Number(account.installationId || 0),
      authorizedByLogin: String(account.authorizedByLogin || '').toLowerCase()
    })];
  }
  return [hashJson(base)];
}

/*
 * How many accounts a session may hold: ten where sessions are kept in the
 * database, three where the whole session is sealed into its cookie, which a
 * browser keeps only up to a few kilobytes.
 */
export function sessionAccountCapacity(databaseConfigured: boolean): number {
  return databaseConfigured ? 10 : 3;
}

/* The host an account's provider answers on: github.com for GitHub, the base URL's host otherwise, or nothing. */
export function providerAuthority(account: Account): string {
  if ((account && account.provider || 'github') === 'github') return 'github.com';
  try { return new URL(String(account && account.baseUrl || '')).host.toLowerCase(); }
  catch { return ''; }
}

/* An id as a provider gives one: a whole number above zero, or 0 for anything else. */
function providerId(value: unknown): number {
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : 0;
}

/*
 * The identity the provider itself gives an account, which no rename changes,
 * or null where the provider did not say.
 *
 * A person's account is its numeric id. A GitHub App connection is its
 * installation and the account that installation belongs to; where every
 * person who authorizes an installation is to keep what they kept apart
 * (perAuthorizer: outside the alpha, which has no tester to hold them apart),
 * it is that person's id as well. The domains are the alpha's own, so an
 * account is keyed alike whether invitations are on or off.
 */
export function providerIdentityKey(account: Account, { perAuthorizer = false }: { readonly perAuthorizer?: boolean } = {}): string | null {
  const provider = String(account && account.provider || 'github');
  const authority = providerAuthority(account);
  if (account && account.authMethod === 'github-app') {
    const installationId = providerId(account.installationId);
    const installationAccountId = providerId(account.installationAccountId);
    if (!installationId || !installationAccountId) return null;
    if (!perAuthorizer) {
      return hashJson({ domain: 'nv-alpha-provider-identity/github-app/v1', provider, authority, authMethod: 'github-app', installationId, installationAccountId });
    }
    const authorizedById = providerId(account.authorizedById);
    if (!authorizedById) return null;
    return hashJson({
      domain: 'nv-provider-identity/github-app-connection/v1', provider, authority, authMethod: 'github-app',
      installationId, installationAccountId, authorizedById
    });
  }
  const providerAccountId = providerId(account && account.providerAccountId);
  if (!providerAccountId) return null;
  return hashJson({ domain: 'nv-alpha-provider-identity/account/v1', provider, authority, providerAccountId });
}

/*
 * The person behind an account, as the provider names them, and the connection
 * the account is: what the identity directory resolves to a principal and a
 * scope. The person is the account itself, or for a GitHub App connection
 * whoever authorized it. Null where the provider gave no id for either.
 */
export interface ProviderSubject {
  readonly provider: string;
  readonly authority: string;
  /* The provider's immutable id of the person, as text. */
  readonly subject: string;
  /* What the provider calls the person now. Shown, and compared with nothing. */
  readonly login: string;
  /* The account's own connection under that person. */
  readonly connection: string;
}

export function providerSubject(account: Account): ProviderSubject | null {
  const provider = String(account && account.provider || 'github');
  const authority = providerAuthority(account);
  if (!authority) return null;
  if (account && account.authMethod === 'github-app') {
    const installationId = providerId(account.installationId);
    const installationAccountId = providerId(account.installationAccountId);
    const authorizedById = providerId(account.authorizedById);
    if (!installationId || !installationAccountId || !authorizedById) return null;
    return {
      provider, authority, subject: String(authorizedById), login: String(account.authorizedByLogin || ''),
      connection: `app:${installationId}:${installationAccountId}:${authorizedById}`
    };
  }
  const providerAccountId = providerId(account && account.providerAccountId);
  if (!providerAccountId) return null;
  return { provider, authority, subject: String(providerAccountId), login: String(account && account.login || ''), connection: `account:${providerAccountId}` };
}

/* A principal's id, as the directory generates and reads it. */
export const PRINCIPAL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/* What the directory says of a scope a session carries: who owns it, and in which session epoch. */
export interface ScopeStanding {
  readonly principalId: string;
  readonly sessionEpoch: number;
}

/*
 * Whether an account a session holds is still who the directory says: its
 * scope is owned by the principal it was issued to, and the session was issued
 * in that principal's current epoch. An account the directory never bound
 * carries no principal and is not current.
 */
export function currentBinding(account: Account, standing: ScopeStanding | undefined): boolean {
  if (!standing || !account || !carriesIdentity(account)) return false;
  return typeof account.principalId === 'string' && account.principalId === standing.principalId
    && Number.isSafeInteger(account.sessionEpoch) && account.sessionEpoch === standing.sessionEpoch;
}

/* Whether two accounts a session holds are one provider account: the same provider and the same id, whatever their logins. */
export function sameProviderAccount(left: Account, right: Account): boolean {
  const id = providerId(left && left.providerAccountId);
  return id > 0 && id === providerId(right && right.providerAccountId)
    && String(left && left.provider || 'github') === String(right && right.provider || 'github');
}

/* Refuses an account this server does not serve, as an answer a request can be given; what it lets through is an account to read. */
export function assertGithubAccount(account: unknown): asserts account is AccountLike & Readonly<Record<string, unknown>> {
  const value = account as AccountLike | null;
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      (value.provider !== undefined && value.provider !== 'github')) {
    throw Object.assign(new Error('Only GitHub accounts are supported. Sign in with GitHub.'), {
      status: 401, code: 'PROVIDER_UNSUPPORTED'
    });
  }
  if (value.baseUrl && value.baseUrl !== 'https://github.com') {
    throw Object.assign(new Error('Custom Git server URLs are not supported'), {
      status: 401, code: 'PROVIDER_AUTHORITY_UNSUPPORTED'
    });
  }
}

export function isGithubAccount(account: unknown): boolean {
  try { assertGithubAccount(account); return true; } catch { return false; }
}

export interface SessionAccounts {
  readonly accounts?: unknown;
  readonly active?: unknown;
  readonly security?: unknown;
  readonly [field: string]: unknown;
}

/*
 * The session as a request may act through it: its GitHub accounts only, or
 * none at all. A session holding nothing else is returned as it is. One that
 * also holds retired accounts keeps them stored, for retention and cleanup,
 * and is read without them; if the selected account is one of them, the
 * session says so (retiredSelection) rather than quietly selecting a GitHub
 * account in its place, and any step-up it held is dropped: the person chooses
 * which identity acts.
 */
/*
 * Whether a session holds a list of accounts. A session is sealed by this
 * server or kept in its own store, and only ever holds accounts the server
 * built, so a list there is a list of accounts.
 */
export function holdsAccounts<S extends SessionAccounts>(session: S): session is S & { accounts: Fields[] } {
  return Array.isArray(session.accounts);
}

export function githubSession<S extends SessionAccounts>(session: S | null | undefined): (S & { accounts: Fields[] }) | (S & { accounts: Fields[]; active: number; retiredSelection: boolean; security: object }) | null {
  if (!session || !holdsAccounts(session)) return null;
  const held: Fields[] = session.accounts;
  const selected = held[Math.min(Math.max(Number(session.active) || 0, 0), held.length - 1)];
  const accounts = held.filter(isGithubAccount);
  if (!accounts.length) return null;
  if (accounts.length === held.length) return session;
  /* Where the selected account now sits, if it is still among them. */
  const listed: readonly unknown[] = accounts;
  const index = listed.indexOf(selected);
  return { ...session, accounts, active: Math.max(0, index), retiredSelection: index < 0, security: { ...(session.security as object), stepUp: null } };
}

/*
 * retiredSelection is computed by githubSession() on each read, from the
 * accounts the session holds. Stored, it would outlive the choice that cleared
 * it, and every provider route would keep asking for an account.
 */
export function persistedSession<S>(data: S): S {
  if (!data || typeof data !== 'object' || !('retiredSelection' in data)) return data;
  const { retiredSelection, ...stored } = data as S & { retiredSelection: unknown };
  void retiredSelection;
  return stored as S;
}
