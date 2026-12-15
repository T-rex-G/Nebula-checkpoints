/*
 * The account page (ADR-102): Clerk signs the person in, the server opens
 * their personal workspace, and the workspace shell (NX-2) is drawn in the
 * panel's place. Served at /account and at every /workspace address only
 * where the deployment names Clerk, with a Content Security Policy of its own
 * that admits the instance's host; the application keeps its stricter one.
 *
 * One page, two kinds of address. /account is the way in; /workspace/... are
 * the workspace's pages (workspace-routes.ts). Which one the bar shows follows
 * the flow's state: an open workspace moves /account to the page the person
 * was sent from, or the overview; a closed one -- signed out, refused,
 * signing out -- moves any workspace address to /account, keeping the page
 * asked for to return to. While the flow is still deciding, the address
 * stays as it was, so a refresh comes back to the same page.
 */
import '../styles/account.css';
import { APP_HEADER, APP_HEADER_VALUE } from '../../../../packages/contracts/src/api-envelope.ts';
import { clerkInstanceHost, loadClerk } from './clerk-scripts.ts';
import { createAccountFlow, type ApiAnswer, type SignOutIntent } from './account-flow.ts';
import { browserLocks, createExchangeCoordinator, createMintClock } from './exchange-lock.ts';
import { createAccountView } from './account-view.ts';
import type { AccountState } from './account-flow.ts';
import { addressWhenClosed, addressWhenOpen } from './workspace-routes.ts';
import type { WorkspaceShellDeps, WorkspaceShellHandle } from './WorkspaceShell.tsx';
import { legacyNotice, queuedCommits, storedHoldings } from './legacy-browser-data.ts';

/* Clerk's form drawn in the design system's own tokens, so it follows the page between light and dark. */
export const CLERK_APPEARANCE = Object.freeze({
  variables: {
    colorPrimary: 'var(--ink)',
    colorPrimaryForeground: 'var(--ink-contrast)',
    colorBackground: 'var(--surface-raised)',
    colorForeground: 'var(--text-primary)',
    colorMutedForeground: 'var(--text-secondary)',
    colorMuted: 'var(--surface-wash)',
    colorNeutral: 'var(--text-primary)',
    colorInput: 'var(--surface-field)',
    colorInputForeground: 'var(--text-primary)',
    colorBorder: 'var(--border-default)',
    colorRing: 'var(--focus-ring)',
    colorDanger: 'var(--status-critical-solid)',
    colorSuccess: 'var(--status-good-solid)',
    colorWarning: 'var(--status-serious-solid)',
    colorShadow: '#000000',
    borderRadius: 'var(--radius-md)',
    fontFamily: 'var(--font-body)',
    fontFamilyButtons: 'var(--font-body)',
    fontSize: '0.875rem'
  },
  elements: {
    rootBox: { width: '100%' },
    cardBox: { width: '100%', maxWidth: '100%', boxShadow: 'none', border: 'none', background: 'transparent' },
    card: { background: 'transparent', boxShadow: 'none', padding: '0', border: 'none' },
    header: { display: 'none' }
  }
});

/* A request that has not answered in this long is a failure the page reports, not a wait it hides behind. */
const REQUEST_TIMEOUT_MS = 15_000;

async function api(method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown): Promise<ApiAnswer> {
  const headers: Record<string, string> = { [APP_HEADER]: APP_HEADER_VALUE };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const response = await fetch(path, {
    method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  });
  let parsed: unknown = null;
  try { parsed = await response.json(); } catch { parsed = null; }
  return { status: response.status, body: parsed };
}

/*
 * That a sign-out was started in this tab and has not finished, kept across a
 * reload so the page finishes it rather than signing in again. A store that
 * cannot be read or written answers 'not started' and keeps nothing: the
 * page still reports the sign-out's outcome and fences itself until it ends.
 */
const SIGN_OUT_INTENT = 'nv-account-signing-out';
function tabIntent(): SignOutIntent {
  const store = (): Storage | null => { try { return window.sessionStorage; } catch { return null; } };
  return {
    read: () => { try { return store()?.getItem(SIGN_OUT_INTENT) === '1'; } catch { return false; } },
    set: () => { try { store()?.setItem(SIGN_OUT_INTENT, '1'); } catch { /* kept in memory only */ } },
    clear: () => { try { store()?.removeItem(SIGN_OUT_INTENT); } catch { /* nothing kept */ } }
  };
}

/* The workspace page to return to after signing in, for this tab only; a store that cannot be used keeps nothing. */
const RETURN_TO = 'nv-workspace-return';
const returnTo = Object.freeze({
  read: (): string | null => { try { return window.sessionStorage.getItem(RETURN_TO); } catch { return null; } },
  set: (path: string): void => { try { window.sessionStorage.setItem(RETURN_TO, path); } catch { /* not kept */ } },
  clear: (): void => { try { window.sessionStorage.removeItem(RETURN_TO); } catch { /* nothing kept */ } }
});

/* The states in which no workspace is open, and none is on its way. */
const CLOSED: ReadonlySet<AccountState['kind']> = new Set(['signed-out', 'refused', 'signing-out', 'sign-out-failed']);

/* The address the bar shows, for this state: see the comment at the top. Only a person's own sign-in is asked to return. */
function place(state: AccountState): void {
  if (state.kind === 'signed-in') {
    const to = addressWhenOpen(window.location.pathname, returnTo.read());
    returnTo.clear();
    if (to) window.history.replaceState(null, '', to);
    return;
  }
  if (!CLOSED.has(state.kind)) return;
  const move = addressWhenClosed(window.location.pathname);
  if (state.kind === 'signing-out' || state.kind === 'sign-out-failed') returnTo.clear();
  else if (move?.remember) returnTo.set(move.remember);
  if (move) window.history.replaceState(null, '', move.replace);
}

/*
 * The workspace shell, loaded the first time a workspace opens and kept: an
 * open workspace draws it, any other state empties it and shows the panel. A
 * shell that cannot be loaded -- this page is older than the files the server
 * now has -- says so, and offers a reload, rather than leave a blank page.
 */
function workspaceHost(deps: WorkspaceShellDeps) {
  const host = document.getElementById('nvWorkspace');
  /* The account page's own title, given back when the workspace closes: the shell names each page in it. */
  const accountTitle = document.title;
  let shell: Promise<WorkspaceShellHandle | null> | null = null;
  const outOfDate = (): null => {
    if (!host) return null;
    const note = document.createElement('p');
    note.className = 'acct-note';
    note.setAttribute('role', 'alert');
    note.textContent = 'This page is out of date and could not open your workspace. Reload to use the current version.';
    const reload = document.createElement('button');
    reload.type = 'button';
    reload.className = 'acct-btn acct-btn-primary';
    reload.textContent = 'Reload';
    reload.addEventListener('click', () => window.location.reload());
    host.replaceChildren(note, reload);
    return null;
  };
  return Object.freeze({
    render(state: AccountState): void {
      if (!host) return;
      const open = state.kind === 'signed-in';
      if (open) document.body.dataset.view = 'workspace';
      else { delete document.body.dataset.view; document.title = accountTitle; }
      host.hidden = !open;
      if (!open && !shell) return;
      if (!shell) {
        shell = (async () => {
          try { return (await import('./WorkspaceShell.tsx')).mountWorkspaceShell(host, deps); } catch { return outOfDate(); }
        })();
      }
      void (async () => { (await shell)?.update(open ? state : null); })();
    }
  });
}

/* The application's cached identity (N2.5): never read on this page, and not left behind by it. */
const LEGACY_IDENTITY = 'nv_me';
function forgetLegacyIdentity(): void {
  [() => window.sessionStorage, () => window.localStorage].forEach(store => { try { store().removeItem(LEGACY_IDENTITY); } catch { /* a store that cannot be used keeps nothing */ } });
}

/* What the earlier application left in this browser, counted and said; nothing of it is read, sent or deleted (legacy-browser-data.ts). */
async function sayLegacyHoldings(): Promise<void> {
  const note = document.getElementById('acctLegacy');
  if (!note) return;
  const area = (read: () => Storage): Storage | null => { try { return read(); } catch { return null; } };
  const factory = (() => { try { return window.indexedDB; } catch { return undefined; } })();
  const said = legacyNotice({ queued: await queuedCommits(factory), ...storedHoldings(area(() => window.localStorage)) });
  if (!said) return;
  note.textContent = said;
  note.hidden = false;
}

async function boot(): Promise<void> {
  forgetLegacyIdentity();
  void sayLegacyHoldings();
  let retry = () => { window.location.reload(); };
  const view = createAccountView(document, { signOut: () => { void flowSignOut(); }, retry: () => retry() });
  let flowSignOut: () => Promise<void> = async () => {};
  view.render({ kind: 'loading' });
  const key = document.querySelector('meta[name="nv-clerk-publishable-key"]')?.getAttribute('content') || '';
  if (!clerkInstanceHost(key)) { view.render({ kind: 'unavailable', reason: 'configuration' }); return; }
  let clerk;
  try {
    clerk = await loadClerk(document, window, key, CLERK_APPEARANCE);
  } catch {
    view.render({ kind: 'unavailable', reason: 'provider' });
    return;
  }
  view.attach(clerk);
  /* The browser's tabs take turns to exchange, each a second after the last mint any of them made. */
  const workspace = workspaceHost({ api, signOut: () => { void flowSignOut(); }, reauthenticate: () => { void flow.refresh(); } });
  const flow = createAccountFlow({
    clerk, api, onState: state => { place(state); view.render(state); workspace.render(state); }, intent: tabIntent(),
    coordinate: createExchangeCoordinator({ locks: browserLocks(window.navigator) }),
    lastExchange: createMintClock(() => { try { return window.localStorage; } catch { return null; } })
  });
  flowSignOut = () => flow.signOut();
  retry = () => { void flow.refresh(); };
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') flow.resumed(); });
  /* Back or forward into a workspace address while none is open: the bar goes back to the way in. The shell keeps its own while one is. */
  window.addEventListener('popstate', () => { if (flow.state().kind !== 'signed-in') place(flow.state()); });
  /* A page the browser kept and shows again may be from before a sign-out: the session is looked at afresh. */
  window.addEventListener('pageshow', event => { if (event.persisted) void flow.refresh(); });
  await flow.start();
}

void boot();
