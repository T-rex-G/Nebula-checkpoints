import { isIP } from 'node:net';
import { loadHostedAlphaLimits } from '../persistence/hosted-readiness.ts';

export { loadHostedAlphaLimits };

type Environment = Readonly<Record<string, string | undefined>>;

/*
 * Which forwarding hops to believe. An explicit NV_TRUSTED_PROXIES list of
 * verified ingress ranges always wins. Without one, a Render web service
 * trusts exactly one hop: Render's ingress is the only public route to the
 * service, and it appends the address it accepted the connection from, so the
 * last entry is the one no client wrote -- trusting nothing there would put
 * every anonymous visitor in the ingress's single rate-limit bucket. Anywhere
 * else nothing is trusted, so a direct client cannot choose its own address.
 */
export function loadTrustedProxies(raw: unknown, env: Environment | null | undefined = process.env): string[] | 1 | false {
  const value = String(raw || '').trim();
  if (!value) return String((env && env.RENDER) || '').trim().toLowerCase() === 'true' ? 1 : false;
  const entries = value.split(',').map(part => part.trim());
  for (const entry of entries) {
    const parts = entry.split('/');
    const family = isIP(parts[0] ?? '');
    const prefix = parts.length === 2 ? Number(parts[1]) : family === 4 ? 32 : 128;
    if (!family || parts.length > 2 || (parts.length === 2 && !/^\d{1,3}$/.test(parts[1] ?? ''))
      || !Number.isInteger(prefix) || prefix <= 0 || prefix > (family === 4 ? 32 : 128)) {
      throw new Error('NV_TRUSTED_PROXIES must contain explicit proxy IP addresses or non-universal CIDR ranges');
    }
  }
  return entries;
}

export function normalizeDatabaseUrl(raw: unknown, options: { readonly production?: unknown; readonly insecure?: unknown } = {}): string {
  const value = String(raw || '').trim();
  if (!value) return '';
  let url: URL;
  try { url = new URL(value); }
  catch { throw new Error('DATABASE_URL is not a valid PostgreSQL URL'); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol)) throw new Error('DATABASE_URL must use postgres:// or postgresql://');

  const production = !!options.production;
  const insecure = !!options.insecure;
  const mode = String(url.searchParams.get('sslmode') || '').toLowerCase();
  if (production && mode === 'disable' && !insecure) throw new Error('DATABASE_URL cannot disable TLS in production');
  if (!insecure && mode !== 'disable') {
    /* node-postgres parses sslmode from the URL and replaces any separate ssl object.
       Normalize to strict hostname/certificate verification instead of mixing settings. */
    url.searchParams.set('sslmode', 'verify-full');
  }
  return url.toString();
}

/*
 * The account workspace is the one product this server runs, and Clerk the
 * one provider its accounts sign in with. A deployment that names no provider,
 * or another, is refused as it starts, in every environment: no setting runs
 * the server without accounts.
 */
export function requireIdentityProvider(env: Environment): void {
  if (String(env.NV_IDENTITY_PROVIDER || '').trim().toLowerCase() === 'clerk') return;
  throw new Error('NV_IDENTITY_PROVIDER must be clerk: this server runs the account workspace, and an account signs in with Clerk.');
}

/*
 * How accounts sign in with Clerk (G1a). The deployment names its instance,
 * the origins a token may be minted for and the instance's public keys, and
 * keeps accounts in PostgreSQL. G1a signs in with a development instance
 * only: a production instance is a later gate's decision, not a setting.
 */
export interface AccountIdentityConfig {
  readonly issuer: string;
  readonly authorizedParties: readonly string[];
  /* The instance's JSON Web Key Set, as JSON; the verifier refuses a set it could not verify safely with. */
  readonly keys: string;
  /* The instance's publishable key, for the sign-in page; public by design. */
  readonly publishableKey: string;
}

export function loadAccountIdentityConfig(env: Environment = process.env, options: { readonly databaseUrl?: unknown } = {}): AccountIdentityConfig {
  requireIdentityProvider(env);
  if (!String(options.databaseUrl || '').trim()) throw new Error('Accounts signed in with Clerk require PostgreSQL DATABASE_URL');
  /* The invitation gate is gone. A deployment that still asks for it meant to admit invited people only, so it is refused, not opened to everyone Clerk signs in. */
  if (!['', 'off'].includes(String(env.NV_ALPHA_ACCESS_MODE || '').trim().toLowerCase())) {
    throw new Error('NV_ALPHA_ACCESS_MODE must be off or unset: this server has no invitation gate, and who may sign in is decided in Clerk');
  }
  const issuer = String(env.NV_CLERK_ISSUER || '').trim();
  let issuerUrl: URL | null = null;
  try { issuerUrl = new URL(issuer); } catch { issuerUrl = null; }
  if (!issuerUrl || issuerUrl.protocol !== 'https:' || issuerUrl.origin !== issuer || !/^[a-z0-9-]+\.clerk\.accounts\.dev$/.test(issuerUrl.host)) {
    throw new Error('NV_CLERK_ISSUER must be a Clerk development instance\'s Frontend API URL, https://<instance>.clerk.accounts.dev');
  }
  const authorizedParties = String(env.NV_CLERK_AUTHORIZED_PARTIES || '').split(',').map(part => part.trim()).filter(Boolean);
  if (authorizedParties.length === 0 || authorizedParties.length > 8) {
    throw new Error('NV_CLERK_AUTHORIZED_PARTIES must name the deployment\'s own origins, comma-separated');
  }
  for (const party of authorizedParties) {
    let url: URL | null = null;
    try { url = new URL(party); } catch { url = null; }
    if (!url || url.origin !== party || !['https:', 'http:'].includes(url.protocol)) {
      throw new Error(`NV_CLERK_AUTHORIZED_PARTIES names an origin, as a browser sends it: ${party}`);
    }
  }
  const keys = String(env.NV_CLERK_JWKS || '').trim();
  if (!keys) throw new Error('NV_CLERK_JWKS must hold the instance\'s JSON Web Key Set');
  const publishableKey = String(env.NV_CLERK_PUBLISHABLE_KEY || '').trim();
  if (publishableKey) {
    const match = /^pk_test_([A-Za-z0-9+/=_-]+)$/.exec(publishableKey);
    const host = match ? Buffer.from(match[1] ?? '', 'base64').toString('utf8').replace(/\$$/, '') : '';
    if (host !== issuerUrl.host) throw new Error('NV_CLERK_PUBLISHABLE_KEY must be the development instance\'s own publishable key');
  }
  return Object.freeze({ issuer, authorizedParties: Object.freeze(authorizedParties), keys, publishableKey });
}

/*
 * Where the native control plane serves the connected-asset routes (NX-4,
 * ADR-112), for the server's bridge to forward to: unset, or an http origin
 * on this machine's loopback, with its port. The bridge hands the plane the
 * account's session cookie, so an address anywhere else is refused at start.
 */
export function loadNativeAssetsUrl(env: Environment = process.env): URL | null {
  const raw = String(env.NV_NATIVE_ASSETS_URL || '').trim();
  if (!raw) return null;
  let url: URL | null = null;
  try { url = new URL(raw); } catch { url = null; }
  if (!url || url.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(url.hostname) || !url.port || url.origin !== raw) {
    throw new Error('NV_NATIVE_ASSETS_URL must be the native control plane\'s loopback origin, http://127.0.0.1:<port> or http://localhost:<port>');
  }
  return url;
}
