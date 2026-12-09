/*
 * What the account page shows, and what moves it from one state to the next
 * (ADR-102). No DOM here: the view draws a state, this decides it.
 *
 * Two sessions meet on this page. Clerk's says who the person is; the
 * server's says what they may do here, and is the one every request uses.
 * The page exchanges a fresh Clerk token for the server's session, confirms
 * it with another fresh token before its ten minutes run out, and ends both
 * when the person signs out. Every state the page shows is one the server or
 * Clerk has actually answered: a workspace is shown only once the server has
 * named it, and a refusal is shown in the words the server's code means.
 */
import type { ClerkLike, ClerkSessionLike } from './clerk-scripts.ts';

export interface AccountWorkspaceView {
  readonly id: string;
  readonly kind: string;
  readonly role: string;
  readonly createdAt: string;
}

export interface AccountBody {
  readonly account: { readonly provider: string; readonly subject: string };
  readonly workspace: AccountWorkspaceView;
  readonly session: { readonly expiresAt: string; readonly verifiedUntil: string };
}

export type Refusal = 'suspended' | 'closed' | 'held' | 'unverified';

export type AccountState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'unavailable'; readonly reason: 'configuration' | 'provider' | 'service' }
  | { readonly kind: 'signed-out' }
  | { readonly kind: 'opening' }
  | { readonly kind: 'signed-in'; readonly body: AccountBody; readonly email: string | null }
  | { readonly kind: 'refused'; readonly refusal: Refusal }
  | { readonly kind: 'signing-out' };

export interface ApiAnswer {
  readonly status: number;
  readonly body: unknown;
}

export interface AccountFlowDeps {
  readonly clerk: ClerkLike;
  /* One request to the server's API, same-origin, with the app header. */
  readonly api: (method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown) => Promise<ApiAnswer>;
  readonly onState: (state: AccountState) => void;
  readonly now?: () => number;
  readonly setTimer?: (callback: () => void, ms: number) => unknown;
  readonly clearTimer?: (handle: unknown) => void;
}

/* The session is confirmed this long before the server would ask for it, so a request never meets the lapse. */
const CONFIRM_MARGIN_MS = 90_000;
const CONFIRM_FLOOR_MS = 15_000;

const REFUSALS: Readonly<Record<string, Refusal>> = Object.freeze({
  ACCOUNT_SUSPENDED: 'suspended',
  ACCOUNT_CLOSED: 'closed',
  IDENTITY_SCOPE_HELD: 'held',
  ACCOUNT_TOKEN_INVALID: 'unverified',
  /* The account was signed out while this sign-in was on its way: Clerk's session is still there, so the person signs in again rather than meeting a form Clerk would skip. */
  ACCOUNT_SIGNED_OUT: 'unverified'
});

function codeOf(body: unknown): string {
  return body && typeof body === 'object' ? String(Reflect.get(body, 'code') || '') : '';
}

/* The server's answer, if it is the shape the routes write; null for anything else. */
export function accountBody(body: unknown): AccountBody | null {
  if (!body || typeof body !== 'object') return null;
  const account: unknown = Reflect.get(body, 'account');
  const workspace: unknown = Reflect.get(body, 'workspace');
  const session: unknown = Reflect.get(body, 'session');
  const text = (value: unknown, key: string) => (value && typeof value === 'object' && typeof Reflect.get(value, key) === 'string' ? String(Reflect.get(value, key)) : null);
  const provider = text(account, 'provider'); const subject = text(account, 'subject');
  const id = text(workspace, 'id'); const kind = text(workspace, 'kind'); const role = text(workspace, 'role'); const createdAt = text(workspace, 'createdAt');
  const expiresAt = text(session, 'expiresAt'); const verifiedUntil = text(session, 'verifiedUntil');
  if (!provider || !subject || !id || !kind || !role || !createdAt || !expiresAt || !verifiedUntil) return null;
  return { account: { provider, subject }, workspace: { id, kind, role, createdAt }, session: { expiresAt, verifiedUntil } };
}

export function createAccountFlow(deps: AccountFlowDeps) {
  const now = deps.now || (() => Date.now());
  const setTimer = deps.setTimer || ((callback: () => void, ms: number) => setTimeout(callback, ms));
  const clearTimer = deps.clearTimer || ((handle: unknown) => clearTimeout(handle as ReturnType<typeof setTimeout>));
  let state: AccountState = { kind: 'loading' };
  let timer: unknown = null;
  let exchanging: Promise<void> | null = null;
  /* The Clerk session the server's session was last exchanged for. */
  let exchangedFor: string | null = null;

  function show(next: AccountState): void {
    state = next;
    deps.onState(next);
  }

  function email(): string | null {
    const address = deps.clerk.user?.primaryEmailAddress?.emailAddress;
    return typeof address === 'string' && address ? address : null;
  }

  function schedule(body: AccountBody): void {
    if (timer !== null) clearTimer(timer);
    const due = Date.parse(body.session.verifiedUntil) - now() - CONFIRM_MARGIN_MS;
    timer = setTimer(() => { timer = null; void confirm(); }, Math.max(CONFIRM_FLOOR_MS, due));
  }

  function signedIn(body: AccountBody): void {
    show({ kind: 'signed-in', body, email: email() });
    schedule(body);
  }

  /* A fresh token from Clerk's live session, never one it has cached: the server spends each token once. */
  async function freshToken(session: ClerkSessionLike): Promise<string | null> {
    try { return await session.getToken({ skipCache: true }); } catch { return null; }
  }

  async function exchange(attempt = 0): Promise<void> {
    const session = deps.clerk.session;
    if (!session) { show({ kind: 'signed-out' }); return; }
    if (state.kind !== 'signed-in' && state.kind !== 'opening') show({ kind: 'opening' });
    const token = await freshToken(session);
    if (!token) { show({ kind: 'unavailable', reason: 'provider' }); return; }
    let answer: ApiAnswer;
    try { answer = await deps.api('POST', '/api/account/session', { token }); } catch { show({ kind: 'unavailable', reason: 'service' }); return; }
    const body = answer.status === 200 ? accountBody(answer.body) : null;
    if (body) { exchangedFor = session.id; signedIn(body); return; }
    const code = codeOf(answer.body);
    /* The token was spent already (a second tab, a retried request): one more fresh one. */
    if (code === 'ACCOUNT_TOKEN_USED' && attempt === 0) { await exchange(1); return; }
    const refusal = REFUSALS[code];
    if (refusal) { show({ kind: 'refused', refusal }); return; }
    show({ kind: 'unavailable', reason: answer.status >= 500 || answer.status === 429 ? 'service' : 'provider' });
  }

  /* One exchange at a time: a confirmation and a sign-in arriving together share it. */
  function once(work: () => Promise<void>): Promise<void> {
    if (!exchanging) exchanging = work().finally(() => { exchanging = null; });
    return exchanging;
  }

  function confirm(): Promise<void> {
    return once(() => exchange());
  }

  /*
   * Where things stand. With a Clerk session, the server's session is
   * exchanged for it afresh: the server renews its own session for the same
   * Clerk session and ends it for any other, so the page never shows one
   * person's workspace under another's sign-in. Without one, a server session
   * that outlived Clerk's ends with it.
   */
  async function refresh(): Promise<void> {
    if (deps.clerk.session) { await once(() => exchange()); return; }
    let answer: ApiAnswer;
    try { answer = await deps.api('GET', '/api/account'); } catch { show({ kind: 'unavailable', reason: 'service' }); return; }
    if (answer.status === 200 && accountBody(answer.body)) { await signOut(); return; }
    if (answer.status === 401) { show({ kind: 'signed-out' }); return; }
    show({ kind: 'unavailable', reason: 'service' });
  }

  async function signOut(): Promise<void> {
    if (timer !== null) { clearTimer(timer); timer = null; }
    show({ kind: 'signing-out' });
    await deps.api('DELETE', '/api/account/session').catch(() => null);
    await deps.clerk.signOut().catch(() => null);
    exchangedFor = null;
    show({ kind: 'signed-out' });
  }

  async function start(): Promise<void> {
    deps.clerk.addListener(resources => {
      const session = resources.session;
      if (!session) {
        /* Signed out of Clerk, here or in another tab: the server's session ends with it. */
        if (state.kind === 'signed-in') void signOut();
        else if (state.kind === 'refused') show({ kind: 'signed-out' });
        return;
      }
      /* A sign-in just finished, or Clerk now holds another person's session: the server is asked afresh. */
      if (state.kind === 'signed-out' || (state.kind === 'signed-in' && session.id !== exchangedFor)) void once(() => exchange());
    });
    await refresh();
  }

  /* The page came back into view: a session whose confirmation is due is confirmed now. */
  function resumed(): void {
    if (state.kind !== 'signed-in') return;
    if (Date.parse(state.body.session.verifiedUntil) - now() <= CONFIRM_MARGIN_MS) void confirm();
  }

  return Object.freeze({ start, refresh, confirm, signOut, resumed, state: () => state });
}

export type AccountFlow = ReturnType<typeof createAccountFlow>;
