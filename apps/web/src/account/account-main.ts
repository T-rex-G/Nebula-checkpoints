/*
 * The account page (ADR-102): Clerk signs the person in, the server opens
 * their personal workspace. Served at /account only where the deployment
 * names Clerk, with a Content Security Policy of its own that admits the
 * instance's host; the application keeps its stricter one.
 */
import '../styles/account.css';
import { APP_HEADER, APP_HEADER_VALUE } from '../../../../packages/contracts/src/api-envelope.ts';
import { clerkInstanceHost, loadClerk } from './clerk-scripts.ts';
import { createAccountFlow, type ApiAnswer, type SignOutIntent } from './account-flow.ts';
import { browserLocks, createExchangeCoordinator, createMintClock } from './exchange-lock.ts';
import { createAccountView } from './account-view.ts';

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

async function boot(): Promise<void> {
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
  const flow = createAccountFlow({
    clerk, api, onState: state => view.render(state), intent: tabIntent(),
    coordinate: createExchangeCoordinator({ locks: browserLocks(window.navigator) }),
    lastExchange: createMintClock(() => { try { return window.localStorage; } catch { return null; } })
  });
  flowSignOut = () => flow.signOut();
  retry = () => { void flow.refresh(); };
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') flow.resumed(); });
  await flow.start();
}

void boot();
