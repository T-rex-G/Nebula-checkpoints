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
 *
 * What Clerk says decides the server's session only when Clerk could say it.
 * A Clerk that loaded without reading its client -- its Frontend API failed,
 * was throttled or timed out -- has no session and no word on whether there
 * is one: that is the provider unavailable, never a sign-out, and the page
 * neither ends the server's session nor keeps an intent to. The server's own
 * verification window bounds that session meanwhile. Only a Clerk that read
 * its client and lists no session signed in on this browser confirms a
 * sign-out.
 *
 * The tabs of one browser take turns to exchange (exchange-lock.ts), and each
 * mints a token only once a second has passed since the browser's last mint:
 * Clerk gives one token a second for a session, and the server spends each
 * once. A tab whose turn comes after another tab of the browser minted first
 * asks the server for the session the shared cookie now holds, and relies on
 * it -- without minting -- when the server shows it verified, comfortably
 * inside its window, for this very Clerk session and user. A token the server
 * says was spent is not sent again; the page mints another after that
 * second, a few times, and then says the provider is unavailable.
 *
 * Three rules hold under any ordering of answers:
 *
 *   - An exchange answers for the Clerk session it was started for. Every
 *     change of Clerk session, and every sign-out, moves a generation on; an
 *     exchange that settles under a later generation is not shown, and the
 *     page exchanges again for the session that is current. A token minted
 *     for a session that is no longer current is never sent. A workspace is
 *     shown only for the user Clerk says is signed in.
 *   - Exchanges run one at a time, so the session cookie the last one set is
 *     the one for the current Clerk session.
 *   - Signing out fences the page: it hides the workspace at once, waits for
 *     an exchange already on its way to settle (so the session that exchange
 *     may have set is the one that ends), then ends the server's session and
 *     Clerk's, and says which of the two did not end if either did not.
 *     Until both have, nothing signs the page in again -- not a Clerk event,
 *     not a confirmation, not a reload: the intent to sign out is kept for the
 *     tab, and the page finishes the sign-out when it next loads.
 */
import type { ClerkLike, ClerkSessionLike } from './clerk-scripts.ts';
import type { MintClock } from './exchange-lock.ts';

export interface AccountWorkspaceView {
  readonly id: string;
  readonly kind: string;
  readonly role: string;
  readonly createdAt: string;
}

export interface AccountBody {
  readonly account: { readonly provider: string; readonly subject: string };
  readonly workspace: AccountWorkspaceView;
  /* The provider session the server's session was verified against. */
  readonly session: { readonly expiresAt: string; readonly verifiedUntil: string; readonly providerSession: string };
}

export type Refusal = 'suspended' | 'closed' | 'held' | 'unverified';

export type AccountState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'unavailable'; readonly reason: 'configuration' | 'provider' | 'service' }
  | { readonly kind: 'signed-out' }
  | { readonly kind: 'opening' }
  | { readonly kind: 'signed-in'; readonly body: AccountBody; readonly email: string | null }
  | { readonly kind: 'refused'; readonly refusal: Refusal }
  | { readonly kind: 'signing-out' }
  /* A sign-out that did not finish: which of the two sessions was confirmed ended. */
  | { readonly kind: 'sign-out-failed'; readonly server: boolean; readonly provider: boolean };

export interface ApiAnswer {
  readonly status: number;
  readonly body: unknown;
  /* Its Retry-After header, where it has one. */
  readonly retryAfter?: string | null;
}

/* Where the page keeps, for this tab, that a sign-out was started and has not finished. */
export interface SignOutIntent {
  read(): boolean;
  set(): void;
  clear(): void;
}

export interface AccountFlowDeps {
  readonly clerk: ClerkLike;
  /* One request to the server's API, same-origin, with the app header. */
  readonly api: (method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown) => Promise<ApiAnswer>;
  readonly onState: (state: AccountState) => void;
  readonly now?: () => number;
  readonly setTimer?: (callback: () => void, ms: number) => unknown;
  readonly clearTimer?: (handle: unknown) => void;
  readonly intent?: SignOutIntent;
  /* Runs one exchange while no other tab of this browser runs one (exchange-lock.ts); without it, at once. */
  readonly coordinate?: <T>(work: () => Promise<T>) => Promise<T>;
  /* When this browser last minted a token; without it, this page's own record. */
  readonly lastExchange?: MintClock;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly random?: () => number;
}

/* Whether the provider says someone is signed in on this browser, says nobody is, or could not say. */
export type ProviderStanding = 'signed-in' | 'signed-out' | 'unknown';

/* The session is confirmed this long before the server would ask for it, so a request never meets the lapse. */
const CONFIRM_MARGIN_MS = 90_000;
const CONFIRM_FLOOR_MS = 15_000;
/* Exchanges overtaken by a newer Clerk session are retried this many times in a row before the page stops and says so. */
const MAX_ROUNDS = 4;
/* Clerk gives one token a second for a session: a mint this soon after the browser's last one would be the same token. */
const TOKEN_SECOND_MS = 1_100;
const TOKEN_JITTER_MS = 300;
/* Tokens the server says were spent are replaced this many times in one exchange before the page says so. */
const MAX_TOKEN_ATTEMPTS = 3;
/* Another tab's mint this recent may have left a confirmed session in the shared cookie: the verification window. */
const ADOPT_WINDOW_MS = 600_000;

const REFUSALS: Readonly<Record<string, Refusal>> = Object.freeze({
  ACCOUNT_SUSPENDED: 'suspended',
  ACCOUNT_CLOSED: 'closed',
  IDENTITY_SCOPE_HELD: 'held',
  ACCOUNT_TOKEN_INVALID: 'unverified',
  /* The account was signed out while this sign-in was on its way: Clerk's session is still there, so the person signs in again rather than meeting a form Clerk would skip. */
  ACCOUNT_SIGNED_OUT: 'unverified'
});

const NO_INTENT: SignOutIntent = Object.freeze({ read: () => false, set: () => undefined, clear: () => undefined });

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
  const expiresAt = text(session, 'expiresAt'); const verifiedUntil = text(session, 'verifiedUntil'); const providerSession = text(session, 'providerSession');
  if (!provider || !subject || !id || !kind || !role || !createdAt || !expiresAt || !verifiedUntil || !providerSession) return null;
  return { account: { provider, subject }, workspace: { id, kind, role, createdAt }, session: { expiresAt, verifiedUntil, providerSession } };
}

/*
 * What the provider says of this browser. A session in the page is someone
 * signed in. Nobody is signed in only when Clerk read its client -- its status
 * is ready -- and the client lists no session signed in on this browser.
 * Anything else, a Clerk still loading, degraded or failed, a client it could
 * not read, or one listing a session the page does not hold, is unknown.
 */
export function providerStanding(clerk: ClerkLike): ProviderStanding {
  if (clerk.session) return 'signed-in';
  const ready = clerk.status === undefined ? clerk.loaded === true : clerk.status === 'ready';
  if (!ready) return 'unknown';
  const listed = clerk.client?.signedInSessions;
  return Array.isArray(listed) && listed.length === 0 ? 'signed-out' : 'unknown';
}

/* This page's own record of its last mint, where no shared one is given. */
function ownMintClock(): MintClock {
  let at = 0;
  let minted = '';
  return { read: () => at, byAnotherTab: () => false, session: () => minted, write: (value, session) => { at = value; minted = session; } };
}

export function createAccountFlow(deps: AccountFlowDeps) {
  const now = deps.now || (() => Date.now());
  const setTimer = deps.setTimer || ((callback: () => void, ms: number) => setTimeout(callback, ms));
  const clearTimer = deps.clearTimer || ((handle: unknown) => clearTimeout(handle as ReturnType<typeof setTimeout>));
  const intent = deps.intent || NO_INTENT;
  const coordinate = deps.coordinate || (<T>(work: () => Promise<T>) => work());
  const lastMint = deps.lastExchange || ownMintClock();
  const sleep = deps.sleep || ((ms: number) => new Promise<void>(resolve => { setTimeout(resolve, ms); }));
  const random = deps.random || Math.random;
  let state: AccountState = { kind: 'loading' };
  let timer: unknown = null;
  /* Moved on by every change of Clerk session and every sign-out: an exchange started under an earlier one is obsolete. */
  let generation = 0;
  /* The Clerk session the server's session was last exchanged for, and the one an exchange is on its way for. */
  let exchangedFor: string | null = null;
  let exchangingFor: string | null = null;
  /* The one exchange loop, and whether something asked for another round while it ran. */
  let running: Promise<void> | null = null;
  let again = false;
  /* A sign-out started and not finished: nothing exchanges while it holds. */
  let fenced = false;
  let signingOut: Promise<void> | null = null;

  function show(next: AccountState): void {
    state = next;
    deps.onState(next);
  }

  function stopTimer(): void {
    if (timer !== null) { clearTimer(timer); timer = null; }
  }

  function email(): string | null {
    const address = deps.clerk.user?.primaryEmailAddress?.emailAddress;
    return typeof address === 'string' && address ? address : null;
  }

  function schedule(body: AccountBody): void {
    stopTimer();
    const due = Date.parse(body.session.verifiedUntil) - now() - CONFIRM_MARGIN_MS;
    timer = setTimer(() => { timer = null; void sync(); }, Math.max(CONFIRM_FLOOR_MS, due));
  }

  /* A fresh token from Clerk's live session, never one it has cached: the server spends each token once. */
  async function freshToken(session: ClerkSessionLike): Promise<string | null> {
    try { return await session.getToken({ skipCache: true }); } catch { return null; }
  }

  /* The wait until a second has passed since this browser's last mint, so Clerk does not give the same token again; null when it has. */
  function untilPastLastMint(): Promise<void> | null {
    const since = now() - lastMint.read();
    if (since >= TOKEN_SECOND_MS) return null;
    return sleep(TOKEN_SECOND_MS - Math.min(TOKEN_SECOND_MS, Math.max(0, since)) + Math.floor(random() * TOKEN_JITTER_MS));
  }

  /*
   * Another tab of this browser minted since this page last did, within the verification window: the shared cookie may
   * already hold a session that tab confirmed for this same Clerk session. It is relied on only when the server shows it
   * verified, for this Clerk session and this user, with more than the confirmation margin left; otherwise null, and the
   * page confirms for itself.
   */
  const mintedByAnotherTab = () => lastMint.byAnotherTab() && now() - lastMint.read() < ADOPT_WINDOW_MS;
  /* Another tab of this browser minted for this Clerk session within the window: it holds the session, whatever this tab's Clerk says. */
  const heldByAnotherTab = (providerSession: string) => mintedByAnotherTab() && lastMint.session() === providerSession;
  async function confirmedByAnotherTab(sid: string, current: () => boolean): Promise<'done' | 'stale' | null> {
    let answer: ApiAnswer;
    try { answer = await deps.api('GET', '/api/account'); } catch { return null; }
    if (!current()) return 'stale';
    const body = answer.status === 200 ? accountBody(answer.body) : null;
    if (!body || body.session.providerSession !== sid || body.account.subject !== deps.clerk.user?.id) return null;
    if (Date.parse(body.session.verifiedUntil) - now() <= CONFIRM_MARGIN_MS) return null;
    exchangedFor = sid;
    show({ kind: 'signed-in', body, email: email() });
    schedule(body);
    return 'done';
  }

  /* One exchange for the Clerk session current when it starts: 'done' when it settled for that session, 'stale' when a later one overtook it. */
  async function exchangeOnce(): Promise<'done' | 'stale'> {
    const session = deps.clerk.session;
    if (!session) {
      show(providerStanding(deps.clerk) === 'signed-out' ? { kind: 'signed-out' } : { kind: 'unavailable', reason: 'provider' });
      return 'done';
    }
    const sid = session.id;
    const started = generation;
    const current = () => !fenced && started === generation && deps.clerk.session?.id === sid;
    exchangingFor = sid;
    if (state.kind !== 'signed-in' && state.kind !== 'opening') show({ kind: 'opening' });
    /* One tab of the browser at a time; a token the server spent already is replaced, after its second, never sent again. */
    return coordinate(async (): Promise<'done' | 'stale'> => {
      if (mintedByAnotherTab()) {
        const adopted = await confirmedByAnotherTab(sid, current);
        if (adopted) return adopted;
      }
      const sent = new Set<string>();
      for (let attempt = 1; ; attempt += 1) {
        const wait = untilPastLastMint();
        if (wait) { await wait; if (!current()) return 'stale'; }
        const token = await freshToken(session);
        lastMint.write(now(), sid);
        /* A token minted for a session that is no longer current is never sent. */
        if (!current()) return 'stale';
        if (!token) { show({ kind: 'unavailable', reason: 'provider' }); return 'done'; }
        if (sent.has(token)) {
          if (attempt >= MAX_TOKEN_ATTEMPTS) { show({ kind: 'unavailable', reason: 'provider' }); return 'done'; }
          continue;
        }
        sent.add(token);
        let answer: ApiAnswer;
        try {
          answer = await deps.api('POST', '/api/account/session', { token });
        } catch {
          if (!current()) return 'stale';
          show({ kind: 'unavailable', reason: 'service' });
          return 'done';
        }
        if (!current()) return 'stale';
        const body = answer.status === 200 ? accountBody(answer.body) : null;
        if (body) {
          /* Shown only for the user Clerk says is signed in: never one person's workspace under another's name. */
          if (body.account.subject !== deps.clerk.user?.id) { show({ kind: 'unavailable', reason: 'provider' }); return 'done'; }
          exchangedFor = sid;
          show({ kind: 'signed-in', body, email: email() });
          schedule(body);
          return 'done';
        }
        const code = codeOf(answer.body);
        /* Spent already: another tab sent Clerk's token for this second, or a retried request did. Another, after the second. */
        if (code === 'ACCOUNT_TOKEN_USED' && attempt < MAX_TOKEN_ATTEMPTS) continue;
        if (code === 'ACCOUNT_TOKEN_USED') { show({ kind: 'unavailable', reason: 'provider' }); return 'done'; }
        const refusal = REFUSALS[code];
        if (refusal) { show({ kind: 'refused', refusal }); return 'done'; }
        show({ kind: 'unavailable', reason: answer.status >= 500 || answer.status === 429 ? 'service' : 'provider' });
        return 'done';
      }
    });
  }

  /* Exchanges, one at a time, until one settles for the Clerk session that is current; nothing while a sign-out holds. */
  function sync(): Promise<void> {
    if (fenced) return signingOut || Promise.resolve();
    if (running) { again = true; return running; }
    running = (async () => {
      let rounds = 0;
      do {
        again = false;
        rounds += 1;
        if ((await exchangeOnce()) === 'stale' && !fenced) again = true;
      } while (again && !fenced && rounds < MAX_ROUNDS);
      if (again && !fenced) show({ kind: 'unavailable', reason: 'provider' });
    })().finally(() => { running = null; exchangingFor = null; });
    return running;
  }

  /*
   * Whether the provider ended this browser's sign-in. Clerk forgets its
   * session in the page even when the provider never heard the sign-out (its
   * call failed, and it says nothing), and the provider then signs the page
   * in again on the next load. So the provider's own list of the sessions
   * signed in on this browser is read again, and only an empty one confirms
   * it. A read that cannot reach the provider leaves the list as it was, which
   * still names the session: that is not a confirmation either.
   */
  async function providerEnded(): Promise<boolean> {
    if (!deps.clerk.client) return false;
    try { await deps.clerk.client.reload(); } catch { /* the list is then what the page last had */ }
    return providerStanding(deps.clerk) === 'signed-out';
  }

  /* Ends the server's session and then Clerk's, and says which did not end if either did not; one sign-out at a time. */
  function signOut(): Promise<void> {
    if (signingOut) return signingOut;
    signingOut = (async () => {
      fenced = true;
      generation += 1;
      intent.set();
      stopTimer();
      show({ kind: 'signing-out' });
      /* An exchange already on its way settles first, so the session it may have set is the one that ends; its answer is not shown. */
      if (running) await running.catch(() => undefined);
      let server = false;
      try {
        const answer = await deps.api('DELETE', '/api/account/session');
        server = answer.status >= 200 && answer.status < 300;
      } catch { server = false; }
      let provider = false;
      try {
        /* With a callback Clerk stays on this page rather than navigating, so its outcome can be reported. */
        await deps.clerk.signOut(() => undefined);
        provider = await providerEnded();
      } catch { provider = false; }
      exchangedFor = null;
      if (server && provider) {
        intent.clear();
        fenced = false;
        show({ kind: 'signed-out' });
      } else {
        show({ kind: 'sign-out-failed', server, provider });
      }
    })().finally(() => { signingOut = null; });
    return signingOut;
  }

  /*
   * Where things stand. With a Clerk session, the server's session is
   * exchanged for it afresh: the server confirms its own session for the
   * same Clerk session and ends it for any other, so the page never shows one
   * person's workspace under another's sign-in. Without one, a server session
   * that outlived Clerk's ends with it -- but only when Clerk could say
   * nobody is signed in: a Clerk that could not read its client decides
   * nothing, and the page says the provider is unavailable. Nor does it when
   * another tab of this browser minted for that very provider session within
   * the verification window: that tab holds the session, so this tab's Clerk
   * speaks for itself alone (a client it read afresh, empty), and one tab's
   * view does not sign every tab out. A sign-out that has not finished is
   * finished first.
   */
  async function refresh(): Promise<void> {
    if (fenced || intent.read()) { await signOut(); return; }
    if (deps.clerk.session) { await sync(); return; }
    if (providerStanding(deps.clerk) !== 'signed-out') { show({ kind: 'unavailable', reason: 'provider' }); return; }
    let answer: ApiAnswer;
    try { answer = await deps.api('GET', '/api/account'); } catch { show({ kind: 'unavailable', reason: 'service' }); return; }
    const held = answer.status === 200 ? accountBody(answer.body) : null;
    if (held && heldByAnotherTab(held.session.providerSession)) { show({ kind: 'unavailable', reason: 'provider' }); return; }
    if (held) { await signOut(); return; }
    if (answer.status === 401) { show({ kind: 'signed-out' }); return; }
    show({ kind: 'unavailable', reason: 'service' });
  }

  function onClerk(resources: { readonly session?: ClerkSessionLike | null }): void {
    /* Before the page has looked, and while a sign-out holds, Clerk's events decide nothing. */
    if (state.kind === 'loading' || fenced) return;
    const session = resources.session || null;
    if (!session) {
      /* Clerk lost its client, not its session: nothing is decided from that, and the server's own window bounds its session. */
      if (providerStanding(deps.clerk) !== 'signed-out') { show({ kind: 'unavailable', reason: 'provider' }); return; }
      /* Signed out of Clerk, here or in another tab: the server's session ends with it, after any exchange on its way. */
      if (running || state.kind === 'signed-in' || state.kind === 'opening') { void signOut(); return; }
      if (state.kind === 'refused') show({ kind: 'signed-out' });
      /* Clerk read its client again after it could not, and nobody is signed in: the server's session is looked at afresh. */
      if (state.kind === 'unavailable' && state.reason === 'provider') void refresh();
      return;
    }
    /* The same session refreshing its token changes nothing; a finished sign-in, or another person's session, is exchanged afresh. */
    if (session.id === exchangingFor || (session.id === exchangedFor && state.kind === 'signed-in')) return;
    generation += 1;
    void sync();
  }

  async function start(): Promise<void> {
    deps.clerk.addListener(onClerk);
    /* A sign-out a reload interrupted is finished here, by refresh, before anything is exchanged. */
    await refresh();
  }

  /* A confirmation: the same exchange, for the session that is current. */
  function confirm(): Promise<void> {
    return sync();
  }

  /* The page came back into view: a session whose confirmation is due is confirmed now. */
  function resumed(): void {
    if (fenced || state.kind !== 'signed-in') return;
    if (Date.parse(state.body.session.verifiedUntil) - now() <= CONFIRM_MARGIN_MS) void sync();
  }

  return Object.freeze({ start, refresh, confirm, signOut, resumed, state: () => state });
}

export type AccountFlow = ReturnType<typeof createAccountFlow>;
