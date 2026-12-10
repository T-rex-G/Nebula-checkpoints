/*
 * Clerk's browser scripts, as the account page loads them (ADR-102).
 *
 * The scripts come from the instance's own Frontend API host -- the only
 * third-party script host the page's policy names -- at exact versions, each
 * with the digest of its bytes. A script that does not match its digest is
 * not run, so a change on the provider's side cannot change what this page
 * executes without a release of ours. The digests are of the files the npm
 * registry publishes for these versions; the instance serves the same bytes.
 *
 * The publishable key names the instance: it is the instance's host, encoded.
 * It comes from the page's own markup, written by the server from its
 * configuration, and the host it names is checked before anything loads.
 */

/* The page Clerk returns to: this one. */
const ACCOUNT_PAGE = '/account';

export const CLERK_SCRIPTS = Object.freeze([
  Object.freeze({ name: 'ui', path: '/npm/@clerk/ui@1.47.2/dist/ui.browser.js', integrity: 'sha384-cF3mpw0n1T6AccVcjKsHZSPtXmfItGBA/MRLzdHha2hPSh8aOWR/T9plDm5uSFi3' }),
  Object.freeze({ name: 'clerk-js', path: '/npm/@clerk/clerk-js@6.50.1/dist/clerk.browser.js', integrity: 'sha384-FOH7cdZIV6ebgeOsyb95clnUv/7kx8Ty2jumQt6nsaavVQsCE3IAt23czf/27Ota' })
]);

/* A development instance's publishable key and the host it names; null for anything else. */
export function clerkInstanceHost(publishableKey: unknown): string | null {
  const match = /^pk_test_([A-Za-z0-9+/=_-]{8,200})$/.exec(String(publishableKey || ''));
  if (!match) return null;
  let decoded = '';
  try { decoded = atob((match[1] ?? '').replace(/-/g, '+').replace(/_/g, '/')); } catch { return null; }
  const host = decoded.endsWith('$') ? decoded.slice(0, -1) : '';
  return /^[a-z0-9-]+\.clerk\.accounts\.dev$/.test(host) ? host : null;
}

/* What the page needs of Clerk: loading it, its session, signing in and out. */
export interface ClerkSessionLike {
  readonly id: string;
  getToken(options?: { readonly skipCache?: boolean }): Promise<string | null>;
}
export interface ClerkUserLike {
  readonly id: string;
  readonly primaryEmailAddress?: { readonly emailAddress?: string } | null;
  readonly fullName?: string | null;
}
/* This browser's client at the provider: the sessions signed in on it, read again from the provider on reload. */
export interface ClerkClientLike {
  reload(): Promise<unknown>;
  readonly signedInSessions?: readonly unknown[];
}

export interface ClerkLike {
  load(options?: unknown): Promise<unknown>;
  /* How far Clerk got: 'ready' once it read its client; 'loading', 'degraded' or 'error' otherwise. */
  readonly status?: string;
  readonly loaded?: boolean;
  readonly session?: ClerkSessionLike | null;
  readonly client?: ClerkClientLike | null;
  readonly user?: ClerkUserLike | null;
  mountSignIn(node: HTMLElement, props?: unknown): void;
  unmountSignIn(node: HTMLElement): void;
  addListener(listener: (resources: { readonly session?: ClerkSessionLike | null }) => void): unknown;
  /* With a callback, Clerk calls it instead of navigating away, so the page can report what happened. */
  signOut(callback?: () => void | Promise<void>): Promise<unknown>;
}

/* Whether what the script left on the window is Clerk, as far as the page uses it. */
function isClerk(value: unknown): value is ClerkLike {
  if (!value || typeof value !== 'object') return false;
  return ['load', 'mountSignIn', 'unmountSignIn', 'addListener', 'signOut'].every(name => typeof Reflect.get(value, name) === 'function');
}

function inject(doc: Document, src: string, integrity: string, publishableKey?: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const script = doc.createElement('script');
    script.src = src;
    script.integrity = integrity;
    script.crossOrigin = 'anonymous';
    script.referrerPolicy = 'no-referrer';
    script.async = false;
    if (publishableKey) script.dataset.clerkPublishableKey = publishableKey;
    script.addEventListener('load', () => resolve(), { once: true });
    script.addEventListener('error', () => reject(new Error('A Clerk script did not load')), { once: true });
    doc.head.append(script);
  });
}

/*
 * Loads both scripts in order and starts Clerk with its interface and the
 * page's appearance. Rejects when the key names no development instance, a
 * script does not load or does not match its digest, or Clerk does not start.
 */
export async function loadClerk(doc: Document, win: Window, publishableKey: string, appearance: unknown): Promise<ClerkLike> {
  const host = clerkInstanceHost(publishableKey);
  if (!host) throw new Error('The page names no Clerk development instance');
  const [ui, core] = CLERK_SCRIPTS;
  if (!ui || !core) throw new Error('The Clerk scripts are not listed');
  await inject(doc, `https://${host}${ui.path}`, ui.integrity);
  await inject(doc, `https://${host}${core.path}`, core.integrity, publishableKey);
  const clerk: unknown = Reflect.get(win, 'Clerk');
  if (!isClerk(clerk)) throw new Error('Clerk did not start');
  /* Every Clerk navigation -- after sign-out above all, which would otherwise land on the application -- returns to this page. */
  await clerk.load({
    ui: { ClerkUI: Reflect.get(win, '__internal_ClerkUICtor') }, appearance,
    signInUrl: ACCOUNT_PAGE, signUpUrl: ACCOUNT_PAGE, afterSignOutUrl: ACCOUNT_PAGE
  });
  return clerk;
}
