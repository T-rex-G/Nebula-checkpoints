import { createPrivateKey } from 'node:crypto';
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


export function normalizeGovernanceRuntimeFailureMode(raw: unknown): 'warn' | 'block' {
  const mode = String(raw || '').trim().toLowerCase() || 'warn';
  if (!['warn', 'block'].includes(mode)) {
    throw new Error('NV_GOVERNANCE_RUNTIME_FAILURE_MODE must be warn or block');
  }
  return mode as 'warn' | 'block';
}

export function loadAlphaAccessConfig(env: Environment = process.env, options: { readonly databaseUrl?: unknown } = {}) {
  const mode = String(env.NV_ALPHA_ACCESS_MODE || 'off').trim().toLowerCase();
  if (!['off', 'invite'].includes(mode)) {
    throw new Error('NV_ALPHA_ACCESS_MODE must be off or invite');
  }

  const enabled = mode === 'invite';
  const pepper = String(env.NV_ALPHA_INVITE_PEPPER || '');
  const termsVersion = String(env.NV_ALPHA_TERMS_VERSION || '').trim();
  if (enabled && !String(options.databaseUrl || '').trim()) {
    throw new Error('Invite alpha access requires PostgreSQL DATABASE_URL');
  }
  if (enabled && Buffer.byteLength(pepper, 'utf8') < 32) {
    throw new Error('NV_ALPHA_INVITE_PEPPER must contain at least 32 bytes');
  }
  if (enabled && !/^\d{4}-\d{2}-\d{2}(?:\.[1-9]\d*)?$/.test(termsVersion)) {
    throw new Error('NV_ALPHA_TERMS_VERSION must be a versioned YYYY-MM-DD value');
  }

  return Object.freeze({
    mode,
    enabled,
    pepper: enabled ? pepper : '',
    termsVersion: enabled ? termsVersion : '',
    inviteTtlMs: 7 * 24 * 60 * 60 * 1000,
    sessionAbsoluteTtlMs: 7 * 24 * 60 * 60 * 1000,
    sessionIdleTtlMs: 24 * 60 * 60 * 1000
  });
}

function normalizeGithubPrivateKey(env: Environment): string {
  const raw = String(env.GITHUB_APP_PRIVATE_KEY || '').trim();
  const encoded = String(env.GITHUB_APP_PRIVATE_KEY_BASE64 || '').trim();
  if (raw && encoded) throw new Error('GitHub App configuration must use only one private-key environment variable');
  let value = raw;
  if (encoded) {
    try { value = Buffer.from(encoded, 'base64').toString('utf8'); }
    catch { throw new Error('GitHub App private key base64 value is invalid'); }
  }
  value = String(value || '').replace(/\\n/g, '\n').trim();
  if (!value) return '';
  try {
    const key = createPrivateKey(value);
    if (key.asymmetricKeyType !== 'rsa') throw new Error('not RSA');
  } catch {
    throw new Error('GitHub App private key must be a valid RSA private key');
  }
  return `${value}\n`;
}

function requireHttpsUrl(raw: unknown, label: string, production: boolean): URL {
  let parsed: URL;
  try { parsed = new URL(String(raw || '').trim()); }
  catch { throw new Error(`${label} must be a valid absolute URL`); }
  if (!['https:', 'http:'].includes(parsed.protocol)) throw new Error(`${label} must use http or https`);
  if (production && parsed.protocol !== 'https:') throw new Error(`${label} must use https in production`);
  if (parsed.username || parsed.password || parsed.hash) throw new Error(`${label} must not contain credentials or a fragment`);
  return parsed;
}

export function loadGithubAppConfig(env: Environment = process.env, options: { readonly production?: unknown } = {}) {
  const appSpecificValues = [
    env.GITHUB_APP_ID, env.GITHUB_APP_SLUG, env.GITHUB_APP_CLIENT_ID,
    env.GITHUB_APP_CLIENT_SECRET, env.GITHUB_APP_PRIVATE_KEY,
    env.GITHUB_APP_PRIVATE_KEY_BASE64, env.GITHUB_APP_CALLBACK_URL,
    env.GITHUB_APP_WEBHOOK_SECRET
  ].map(value => String(value || '').trim());
  if (!appSpecificValues.some(Boolean)) return { enabled: false as const };

  const appIdText = String(env.GITHUB_APP_ID || '').trim();
  const slug = String(env.GITHUB_APP_SLUG || '').trim().toLowerCase();
  const clientId = String(env.GITHUB_APP_CLIENT_ID || '').trim();
  const clientSecret = String(env.GITHUB_APP_CLIENT_SECRET || '').trim();
  const privateKey = normalizeGithubPrivateKey(env);
  let callbackRaw = String(env.GITHUB_APP_CALLBACK_URL || '').trim();
  if (!callbackRaw && String(env.PUBLIC_BASE_URL || '').trim()) {
    const base = requireHttpsUrl(env.PUBLIC_BASE_URL, 'PUBLIC_BASE_URL', !!options.production);
    callbackRaw = new URL('/api/github-app/oauth/callback', base).toString();
  }

  const missing: string[] = [];
  if (!appIdText) missing.push('GITHUB_APP_ID');
  if (!slug) missing.push('GITHUB_APP_SLUG');
  if (!clientId) missing.push('GITHUB_APP_CLIENT_ID');
  if (!clientSecret) missing.push('GITHUB_APP_CLIENT_SECRET');
  if (!privateKey) missing.push('GITHUB_APP_PRIVATE_KEY');
  if (!callbackRaw) missing.push('GITHUB_APP_CALLBACK_URL or PUBLIC_BASE_URL');
  if (missing.length) throw new Error(`GitHub App configuration is incomplete: missing ${missing.join(', ')}`);

  const appId = Number(appIdText);
  if (!Number.isSafeInteger(appId) || appId <= 0) throw new Error('GITHUB_APP_ID must be a positive integer');
  if (!/^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$/.test(slug)) throw new Error('GITHUB_APP_SLUG is invalid');
  if (!/^[A-Za-z0-9._-]{3,200}$/.test(clientId)) throw new Error('GITHUB_APP_CLIENT_ID is invalid');
  if (clientSecret.length < 10 || clientSecret.length > 1000) throw new Error('GITHUB_APP_CLIENT_SECRET is invalid');

  const callback = requireHttpsUrl(callbackRaw, 'GITHUB_APP_CALLBACK_URL', !!options.production);
  if (callback.search) throw new Error('GITHUB_APP_CALLBACK_URL must not contain a query string');
  const callbackPath = callback.pathname.replace(/\/+$/, '');
  if (!callbackPath.endsWith('/api/github-app/oauth/callback')) {
    throw new Error('GITHUB_APP_CALLBACK_URL must end with /api/github-app/oauth/callback');
  }
  const setupUrl = new URL('/api/github-app/setup', callback).toString();
  const webhookSecret = String(env.GITHUB_APP_WEBHOOK_SECRET || '').trim();
  if (webhookSecret && (webhookSecret.length < 16 || webhookSecret.length > 1000)) {
    throw new Error('GITHUB_APP_WEBHOOK_SECRET must contain at least 16 characters');
  }

  return Object.freeze({
    enabled: true,
    appId,
    slug,
    clientId,
    clientSecret,
    privateKey,
    callbackUrl: callback.toString(),
    setupUrl,
    webhookSecret,
    webhookConfigured: !!webhookSecret,
    apiBase: 'https://api.github.com',
    webBase: 'https://github.com'
  });
}


/*
 * How accounts sign in: off, or with Clerk (G1a). Off is the default and
 * registers nothing. With Clerk the deployment names its instance, the
 * origins a token may be minted for and the instance's public keys, and keeps
 * accounts in PostgreSQL. G1a signs in with a development instance only: a
 * production instance is a later gate's decision, not a setting. Accounts
 * and the invitation alpha are not run together.
 */
export interface AccountIdentityConfig {
  readonly enabled: boolean;
  readonly provider: 'clerk' | null;
  readonly issuer: string;
  readonly authorizedParties: readonly string[];
  /* The instance's JSON Web Key Set, as JSON; the verifier refuses a set it could not verify safely with. */
  readonly keys: string;
  /* The instance's publishable key, for the sign-in page; public by design. */
  readonly publishableKey: string;
}

export function loadAccountIdentityConfig(env: Environment = process.env, options: { readonly databaseUrl?: unknown; readonly alphaMode?: unknown } = {}): AccountIdentityConfig {
  const provider = String(env.NV_IDENTITY_PROVIDER || 'off').trim().toLowerCase();
  if (!['off', 'clerk'].includes(provider)) throw new Error('NV_IDENTITY_PROVIDER must be off or clerk');
  if (provider === 'off') {
    return Object.freeze({ enabled: false, provider: null, issuer: '', authorizedParties: Object.freeze([]), keys: '', publishableKey: '' });
  }
  if (!String(options.databaseUrl || '').trim()) throw new Error('Accounts signed in with Clerk require PostgreSQL DATABASE_URL');
  if (options.alphaMode === 'invite') throw new Error('Accounts signed in with Clerk are not run with the invitation alpha: set NV_ALPHA_ACCESS_MODE=off');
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
  return Object.freeze({ enabled: true, provider: 'clerk', issuer, authorizedParties: Object.freeze(authorizedParties), keys, publishableKey });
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
