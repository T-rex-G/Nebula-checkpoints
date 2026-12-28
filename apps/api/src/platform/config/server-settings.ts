/*
 * The server's settings, read from the environment once at startup.
 *
 * Two readings, because a misconfigured deployment is told about the first
 * thing wrong: the secrets and the keys derived from them first, then
 * everything else. Each check runs in the order it always has, and throws the
 * message it always has. The first asks whether production is meant: NODE_ENV
 * is compared exactly wherever the server reads it, so a value that is
 * production in all but its case or spacing would start a development server
 * -- the development secret accepted, cookies without Secure, the database's
 * TLS left to its URL -- where production was meant. It is refused instead.
 *
 * Every keyed construction derives its own key from SESSION_SECRET through a
 * distinct HKDF purpose (see ../crypto/key-derivation.ts for why the previous
 * shared key was a hazard even though nothing was exploitable). The limits a
 * hosted deployment publishes win over the local variables, which are clamped
 * to the ranges the server can honour.
 */
import { deriveKey, KEY_PURPOSES } from '../crypto/key-derivation.ts';
import { loadAccountIdentityConfig, loadHostedAlphaLimits, loadNativeAssetsUrl, normalizeDatabaseUrl, type AccountIdentityConfig } from './config.ts';
import { assetHalves, type AssetHalves } from '../../../../../packages/contracts/src/asset-halves.ts';

type Environment = Readonly<Record<string, string | undefined>>;

const DEVELOPMENT_SECRET = 'dev-secret-change-me';

/* The secret itself is not among them: each construction is handed the key derived for it and nothing else. */
export interface ServerSecrets {
  readonly port: string | number;
  readonly hostingProfile: 'local' | 'hosted-alpha';
  readonly databaseMigrationMode: 'apply' | 'verify';
  /* Applying migrations while the native plane is at work, which the runner otherwise refuses. */
  readonly databaseMigrationAllowActiveWriters: boolean;
  readonly keys: {
    readonly rateLimitIdentity: Buffer;
    readonly accountSessionValueTag: Buffer;
    readonly stagingAccessCookie: Buffer;
  };
}

/* A local variable's whole number, defaulted and clamped, as `Math.min(Math.max(parseInt(v || d, 10) || d, lo), hi)`. */
function clamped(raw: string | undefined, fallback: number, low: number, high: number): number {
  return Math.min(Math.max(parseInt(raw || String(fallback), 10) || fallback, low), high);
}

export function loadServerSecrets(env: Environment): ServerSecrets {
  const production = env.NODE_ENV === 'production';
  if (!production && String(env.NODE_ENV || '').trim().toLowerCase() === 'production') {
    throw new Error('NODE_ENV must be exactly production: a value that differs only in case or spacing would start a development server.');
  }
  const port = env.PORT || 10000;
  const secret = env.SESSION_SECRET || DEVELOPMENT_SECRET;
  const hostingProfile = String(env.NV_DEPLOYMENT_PROFILE || 'local').trim().toLowerCase();
  if (hostingProfile !== 'local' && hostingProfile !== 'hosted-alpha') {
    throw new Error('NV_DEPLOYMENT_PROFILE must be local or hosted-alpha');
  }
  const databaseMigrationMode = String(env.NV_DATABASE_MIGRATION_MODE || 'apply').trim().toLowerCase();
  if (databaseMigrationMode !== 'apply' && databaseMigrationMode !== 'verify') {
    throw new Error('NV_DATABASE_MIGRATION_MODE must be apply or verify');
  }
  if (hostingProfile === 'hosted-alpha' && production && databaseMigrationMode !== 'verify') {
    throw new Error('hosted-alpha production requires NV_DATABASE_MIGRATION_MODE=verify');
  }
  const allowActiveWriters = String(env.NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS || '').trim();
  if (allowActiveWriters !== '' && allowActiveWriters !== '1') {
    throw new Error('NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS must be 1 when set');
  }
  const databaseMigrationAllowActiveWriters = allowActiveWriters === '1';
  if (databaseMigrationAllowActiveWriters && hostingProfile === 'hosted-alpha' && production) {
    throw new Error('hosted-alpha production refuses NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS: stop the native plane before migrating');
  }
  if (production && secret === DEVELOPMENT_SECRET) throw new Error('SESSION_SECRET must be configured in production.');
  if (production && Buffer.byteLength(secret, 'utf8') < 32) {
    throw new Error(
      'SESSION_SECRET must contain at least 32 bytes in production. ' +
      'Generate one with: node -e "console.log(require(\'crypto\').randomBytes(48).toString(\'hex\'))"'
    );
  }
  return Object.freeze({
    port, hostingProfile, databaseMigrationMode, databaseMigrationAllowActiveWriters,
    keys: Object.freeze({
      rateLimitIdentity: deriveKey(secret, KEY_PURPOSES.RATE_LIMIT_IDENTITY),
      accountSessionValueTag: deriveKey(secret, KEY_PURPOSES.ACCOUNT_SESSION_VALUE_TAG),
      stagingAccessCookie: deriveKey(secret, KEY_PURPOSES.STAGING_ACCESS_COOKIE)
    })
  });
}

export interface ServerSettings {
  readonly databaseUrl: string;
  /* The identity provider's instance accounts sign in with (G1a). */
  readonly accountIdentity: AccountIdentityConfig;
  /* The native control plane's loopback origin, for the connected-asset bridge (NX-4); none unless configured. */
  readonly nativeAssets: URL | null;
  /* Which halves of the connected assets that plane serves: neither without one. */
  readonly nativeAssetHalves: AssetHalves;
  /* How long rows of the earlier product's events and sessions are kept: they age out until a migration drops their tables. */
  readonly eventRetentionDays: number;
  readonly sessionRetentionDays: number;
  /* Live streams open for one account, and in the process. */
  readonly liveClientsPerRepo: number;
  readonly liveClientsTotal: number;
}

export function loadServerSettings(env: Environment, secrets: Pick<ServerSecrets, 'hostingProfile'>): ServerSettings {
  const hostedLimits = secrets.hostingProfile === 'hosted-alpha' ? loadHostedAlphaLimits(env) : null;
  const databaseUrl = normalizeDatabaseUrl(env.DATABASE_URL || '', { production: env.NODE_ENV === 'production', insecure: env.NV_DB_INSECURE === '1' });
  const accountIdentity = loadAccountIdentityConfig(env, { databaseUrl });
  const nativeAssets = loadNativeAssetsUrl(env);
  return Object.freeze({
    databaseUrl, accountIdentity, nativeAssets, nativeAssetHalves: assetHalves(nativeAssets !== null, env.NV_NATIVE_ASSETS_SERVES),
    eventRetentionDays: hostedLimits?.eventRetentionDays ?? clamped(env.NV_EVENT_RETENTION_DAYS, 90, 7, 730),
    sessionRetentionDays: hostedLimits?.sessionRetentionDays ?? clamped(env.NV_SESSION_RETENTION_DAYS, 35, 7, 365),
    liveClientsPerRepo: hostedLimits?.liveClientsPerRepo ?? clamped(env.NV_LIVE_CLIENTS_PER_REPO, 5, 1, 20),
    liveClientsTotal: hostedLimits?.liveClientsTotal ?? clamped(env.NV_LIVE_CLIENTS_TOTAL, 100, 10, 500)
  });
}
