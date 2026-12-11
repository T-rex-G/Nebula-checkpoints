/*
 * The staging access boundary's configuration (ADR-103).
 *
 * A development deployment that signs accounts in with the identity
 * provider's development instance answers on a public address. The provider
 * restricts who may register, but a development instance cannot restrict who
 * may reach the deployment, and the free hosting plan offers no inbound
 * address rule. This boundary is what restricts it: every request is refused
 * unless it carries a credential the operator issued, except the platform's
 * liveness probe.
 *
 * The variable holds no secret. Each entry is a key id, a scope, the SHA-256
 * digest of the credential and the instant it stops working:
 *
 *   NV_STAGING_ACCESS=k7a1/full/<64 hex>/2026-12-24T18:00:00Z,m2b4/monitor/<64 hex>/2027-01-10T00:00:00Z
 *
 * or the single word `closed`, which keeps the boundary in place and admits
 * no one (the emergency containment an operator reaches for without a
 * redeploy of code). The credential itself, `nvst.<key id>.<43 base64url>`,
 * is 256 bits from the operating system's generator, issued by
 * scripts/staging-access.js on the operator's machine and kept there.
 *
 * Required -- the process refuses to start without it -- wherever accounts
 * are enabled on a hosted deployment, since the account mode supports only a
 * development instance. Anywhere else an empty value leaves the boundary off.
 * A value that is present is always read strictly: a malformed entry, a
 * repeated key id or digest, more than four entries, or a credential that
 * would outlive its scope's ceiling refuses startup rather than admitting
 * more than the operator wrote. An entry that has expired is kept and admits
 * nothing, so a restart after the window closes stays closed instead of
 * failing to start.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { SHA256_HEX } from '../../../../../packages/contracts/src/ids.ts';

type Environment = Readonly<Record<string, string | undefined>>;

export const STAGING_ACCESS_VARIABLE = 'NV_STAGING_ACCESS';
export const STAGING_TOKEN_HEADER = 'x-nv-staging-token';
export const STAGING_SCOPES = Object.freeze(['full', 'monitor'] as const);
export type StagingScope = (typeof STAGING_SCOPES)[number];

const DAY_MS = 24 * 60 * 60 * 1000;
/* How far ahead of startup an entry may expire: a qualification window, and a month of daily monitoring. */
export const STAGING_SCOPE_CEILING_MS: Readonly<Record<StagingScope, number>> = Object.freeze({ full: 14 * DAY_MS, monitor: 35 * DAY_MS });
export const STAGING_MAX_ENTRIES = 4;

const KEY_ID = /^[a-z0-9]{4,16}$/;
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const TOKEN = /^nvst\.([a-z0-9]{4,16})\.[A-Za-z0-9_-]{43}$/;
const TOKEN_MAX_LENGTH = 80;

export interface StagingCredential {
  readonly keyId: string;
  readonly scope: StagingScope;
  readonly digest: Buffer;
  readonly expiresAt: number;
}

export type StagingAccessConfig =
  | { readonly mode: 'off' }
  | { readonly mode: 'closed' }
  | { readonly mode: 'on'; readonly credentials: readonly StagingCredential[] };

export interface StagingRequirementInput {
  readonly hostingProfile: 'local' | 'hosted-alpha';
  readonly accountsEnabled: boolean;
}

/* Hosted is any of the three a deployment can say it is; the platform sets RENDER itself, so forgetting the profile does not open it. */
export function stagingAccessRequired(env: Environment, { hostingProfile, accountsEnabled }: StagingRequirementInput): boolean {
  if (!accountsEnabled) return false;
  return hostingProfile === 'hosted-alpha' || env.NODE_ENV === 'production' || /^true$/i.test(String(env.RENDER || '').trim());
}

function isScope(value: string): value is StagingScope {
  return value === 'full' || value === 'monitor';
}

function entryError(index: number, problem: string): Error {
  return new Error(`${STAGING_ACCESS_VARIABLE} entry ${index + 1} ${problem}`);
}

export function loadStagingAccessConfig(env: Environment, { required, now = Date.now() }: { readonly required: boolean; readonly now?: number }): StagingAccessConfig {
  const raw = String(env.NV_STAGING_ACCESS ?? '').trim();
  if (!raw) {
    if (required) {
      throw new Error(`${STAGING_ACCESS_VARIABLE} is required where accounts are enabled on a hosted deployment: ` +
        'set it to the issued credential entries, or to closed');
    }
    return Object.freeze({ mode: 'off' as const });
  }
  if (raw === 'closed') return Object.freeze({ mode: 'closed' as const });
  const entries = raw.split(',').map(entry => entry.trim());
  if (entries.length > STAGING_MAX_ENTRIES) throw new Error(`${STAGING_ACCESS_VARIABLE} holds at most ${STAGING_MAX_ENTRIES} entries`);
  const keyIds = new Set<string>();
  const digests = new Set<string>();
  const credentials = entries.map((entry, index) => {
    const fields = entry.split('/');
    if (fields.length !== 4) throw entryError(index, 'must be key id/scope/sha-256 digest/expiry');
    const [keyId = '', scope = '', digest = '', expiry = ''] = fields;
    if (!KEY_ID.test(keyId)) throw entryError(index, 'has a key id that is not 4-16 lowercase letters or digits');
    if (!isScope(scope)) throw entryError(index, 'has a scope that is neither full nor monitor');
    if (!SHA256_HEX.test(digest)) throw entryError(index, 'has a digest that is not 64 lowercase hex characters');
    if (!INSTANT.test(expiry) || !Number.isFinite(Date.parse(expiry))) throw entryError(index, 'has an expiry that is not YYYY-MM-DDTHH:MM:SSZ');
    const expiresAt = Date.parse(expiry);
    if (new Date(expiresAt).toISOString().replace('.000Z', 'Z') !== expiry) throw entryError(index, 'has an expiry that is not a real instant');
    if (expiresAt - now > STAGING_SCOPE_CEILING_MS[scope]) {
      throw entryError(index, `expires more than ${STAGING_SCOPE_CEILING_MS[scope] / DAY_MS} days ahead, the ceiling for ${scope}`);
    }
    if (keyIds.has(keyId)) throw entryError(index, 'repeats a key id');
    if (digests.has(digest)) throw entryError(index, 'repeats a digest');
    keyIds.add(keyId);
    digests.add(digest);
    return Object.freeze({ keyId, scope, digest: Buffer.from(digest, 'hex'), expiresAt });
  });
  return Object.freeze({ mode: 'on' as const, credentials: Object.freeze(credentials) });
}

/* What a startup log may say about the configuration: never a digest. */
export function describeStagingAccess(config: StagingAccessConfig, now: number = Date.now()) {
  if (config.mode !== 'on') return Object.freeze({ mode: config.mode });
  return Object.freeze({
    mode: config.mode,
    credentials: config.credentials.map(credential => Object.freeze({
      keyId: credential.keyId, scope: credential.scope,
      expiresAt: new Date(credential.expiresAt).toISOString(), expired: credential.expiresAt <= now
    }))
  });
}

export function stagingTokenDigest(token: string): Buffer {
  return createHash('sha256').update(token, 'utf8').digest();
}

/*
 * The credential a presented value is, if any: the entry its key id names,
 * compared by digest in constant time. A value of the wrong shape is never
 * hashed against anything.
 */
export function matchStagingToken(config: StagingAccessConfig, presented: unknown): StagingCredential | null {
  if (config.mode !== 'on' || typeof presented !== 'string' || presented.length > TOKEN_MAX_LENGTH) return null;
  const shape = TOKEN.exec(presented);
  if (!shape) return null;
  const credential = config.credentials.find(each => each.keyId === shape[1]);
  if (!credential) return null;
  return timingSafeEqual(stagingTokenDigest(presented), credential.digest) ? credential : null;
}

/* Issues a credential: the value the operator keeps and the entry the deployment holds. */
export function issueStagingCredential({ keyId, scope, expiresAt }: { readonly keyId: string; readonly scope: StagingScope; readonly expiresAt: number }) {
  if (!KEY_ID.test(keyId)) throw new Error('key id must be 4-16 lowercase letters or digits');
  if (!isScope(scope)) throw new Error('scope must be full or monitor');
  const token = `nvst.${keyId}.${randomBytes(32).toString('base64url')}`;
  const expiry = new Date(expiresAt).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return Object.freeze({ token, entry: `${keyId}/${scope}/${stagingTokenDigest(token).toString('hex')}/${expiry}` });
}
