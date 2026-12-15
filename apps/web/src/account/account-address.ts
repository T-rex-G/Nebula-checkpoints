/*
 * The account page's address bar (NX-2): which address it shows for the
 * account flow's state, and the workspace page a person asked for, kept for
 * this tab until they are signed in.
 *
 *   - Signed in at /account, the bar moves to the page remembered, when it is
 *     a workspace page, or to the workspace's home.
 *   - Closed -- signed out, refused, signing out -- no workspace address stays
 *     in the bar: it moves to /account. The page asked for is remembered,
 *     unless the person is signing out.
 *   - Back or forward into a workspace address while no workspace is open is
 *     placed again; a page the browser kept and shows again is looked at
 *     afresh.
 *
 * Moved out of account-main.ts unchanged, so a real browser can hold it
 * (test/e2e/account-address.spec.js) without the identity provider's scripts.
 */
import type { AccountState } from './account-flow.ts';
import { addressWhenClosed, addressWhenOpen } from './workspace-routes.ts';

/* The workspace page to return to after signing in, for this tab only. */
export const RETURN_TO = 'nv-workspace-return';

/* The states in which no workspace is open, and none is on its way. */
const CLOSED: ReadonlySet<AccountState['kind']> = new Set(['signed-out', 'refused', 'signing-out', 'sign-out-failed']);

export interface AddressWindow {
  readonly location: { readonly pathname: string };
  readonly history: { replaceState(data: unknown, unused: string, url: string): void };
  readonly sessionStorage: Storage;
  addEventListener(type: 'popstate' | 'pageshow', listener: (event: Event) => void): void;
}

export function createAddressKeeper(win: AddressWindow) {
  /* A store that cannot be used keeps nothing. */
  const returnTo = Object.freeze({
    read: (): string | null => { try { return win.sessionStorage.getItem(RETURN_TO); } catch { return null; } },
    set: (path: string): void => { try { win.sessionStorage.setItem(RETURN_TO, path); } catch { /* not kept */ } },
    clear: (): void => { try { win.sessionStorage.removeItem(RETURN_TO); } catch { /* nothing kept */ } }
  });

  /* The address the bar shows, for this state. Only a person's own sign-in is asked to return. */
  function place(state: AccountState): void {
    if (state.kind === 'signed-in') {
      const to = addressWhenOpen(win.location.pathname, returnTo.read());
      returnTo.clear();
      if (to) win.history.replaceState(null, '', to);
      return;
    }
    if (!CLOSED.has(state.kind)) return;
    const move = addressWhenClosed(win.location.pathname);
    if (state.kind === 'signing-out' || state.kind === 'sign-out-failed') returnTo.clear();
    else if (move?.remember) returnTo.set(move.remember);
    if (move) win.history.replaceState(null, '', move.replace);
  }

  /*
   * Back or forward into a workspace address while none is open: the bar goes
   * back to the way in; the shell keeps its own while one is. A page the
   * browser kept and shows again may be from before a sign-out: it is looked
   * at afresh.
   */
  function watch(current: () => AccountState, refresh: () => void): void {
    win.addEventListener('popstate', () => { if (current().kind !== 'signed-in') place(current()); });
    win.addEventListener('pageshow', event => { if ((event as PageTransitionEvent).persisted) refresh(); });
  }

  return Object.freeze({ place, watch });
}
