/*
 * The account page (ADR-102): Clerk signs the person in, the server opens
 * their personal workspace. Served at /account only where the deployment
 * names Clerk, with a Content Security Policy of its own that admits the
 * instance's host; the application keeps its stricter one.
 */
import '../styles/account.css';
import { APP_HEADER, APP_HEADER_VALUE } from '../../../../packages/contracts/src/api-envelope.ts';
import { clerkInstanceHost, loadClerk } from './clerk-scripts.ts';
import { createAccountFlow, type ApiAnswer } from './account-flow.ts';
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

async function api(method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown): Promise<ApiAnswer> {
  const headers: Record<string, string> = { [APP_HEADER]: APP_HEADER_VALUE };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const response = await fetch(path, {
    method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  let parsed: unknown = null;
  try { parsed = await response.json(); } catch { parsed = null; }
  return { status: response.status, body: parsed };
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
  const flow = createAccountFlow({ clerk, api, onState: state => view.render(state) });
  flowSignOut = () => flow.signOut();
  retry = () => { void flow.refresh(); };
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') flow.resumed(); });
  await flow.start();
}

void boot();
