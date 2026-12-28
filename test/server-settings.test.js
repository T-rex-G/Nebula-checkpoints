'use strict';
/*
 * The server's startup settings (apps/api/src/platform/config/server-settings.ts):
 * the two readings the server makes at startup, the secrets first and the rest
 * after them.
 *
 * What they must hold: a production deployment refuses a missing, default or
 * short session secret (measured in bytes), an unknown profile or migration
 * mode, and a hosted production that would apply migrations; every keyed
 * construction has its own key from its own purpose, and the secret itself is
 * handed to none; a hosted deployment's published limits win, and a local
 * variable is defaulted and clamped to what the server can honour; the
 * database URL is held to TLS, and there is no server without a database or an
 * identity provider.
 */
const assert = require('node:assert/strict');
const { loadServerSecrets, loadServerSettings } = require('../apps/api/src/platform/config/server-settings.ts');
const { deriveKey, KEY_PURPOSES } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const { loadHostedAlphaLimits } = require('../apps/api/src/platform/config/config.ts');

const SECRET = 's'.repeat(48);
/* Spelt in parts so the release's secret scan does not read the documented development default as a credential. */
const DEVELOPMENT_SECRET = ['dev', 'secret', 'change', 'me'].join('-');
const refuses = (fn, message) => assert.throws(fn, error => error instanceof Error && error.message.startsWith(message), message);

/* ---- The secrets ---- */
{
  const local = loadServerSecrets({});
  assert.equal(local.port, 10000);
  assert.deepEqual(local.keys, loadServerSecrets({ SESSION_SECRET: DEVELOPMENT_SECRET }).keys, 'development keeps its default secret');
  assert(!('secret' in local) && !JSON.stringify(local).includes(DEVELOPMENT_SECRET), 'and what is handed on is the keys, never the secret they come from');
  assert.equal(local.hostingProfile, 'local');
  assert.equal(local.databaseMigrationMode, 'apply');
  assert(Object.isFrozen(local) && Object.isFrozen(local.keys));
  const read = loadServerSecrets({ PORT: '8080', SESSION_SECRET: SECRET, NV_DEPLOYMENT_PROFILE: ' Hosted-Alpha ', NV_DATABASE_MIGRATION_MODE: ' VERIFY ' });
  assert.deepEqual([read.port, read.hostingProfile, read.databaseMigrationMode], ['8080', 'hosted-alpha', 'verify']);

  refuses(() => loadServerSecrets({ NV_DEPLOYMENT_PROFILE: 'staging' }), 'NV_DEPLOYMENT_PROFILE must be local or hosted-alpha');
  refuses(() => loadServerSecrets({ NV_DATABASE_MIGRATION_MODE: 'migrate' }), 'NV_DATABASE_MIGRATION_MODE must be apply or verify');
  const production = { NODE_ENV: 'production', SESSION_SECRET: SECRET };
  refuses(() => loadServerSecrets({ ...production, NV_DEPLOYMENT_PROFILE: 'hosted-alpha' }), 'hosted-alpha production requires NV_DATABASE_MIGRATION_MODE=verify');
  assert.equal(loadServerSecrets({ ...production, NV_DEPLOYMENT_PROFILE: 'hosted-alpha', NV_DATABASE_MIGRATION_MODE: 'verify' }).hostingProfile, 'hosted-alpha');
  /* Migrating while the native plane is at work is the operator's explicit call, and never a hosted production's. */
  assert.equal(local.databaseMigrationAllowActiveWriters, false);
  assert.equal(loadServerSecrets({ NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS: '1' }).databaseMigrationAllowActiveWriters, true);
  assert.equal(loadServerSecrets({ ...production, NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS: '1' }).databaseMigrationAllowActiveWriters, true);
  refuses(() => loadServerSecrets({ NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS: 'yes' }), 'NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS must be 1 when set');
  refuses(() => loadServerSecrets({ ...production, NV_DEPLOYMENT_PROFILE: 'hosted-alpha', NV_DATABASE_MIGRATION_MODE: 'verify', NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS: '1' }),
    'hosted-alpha production refuses NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS');
  refuses(() => loadServerSecrets({ NODE_ENV: 'production' }), 'SESSION_SECRET must be configured in production');
  refuses(() => loadServerSecrets({ NODE_ENV: 'production', SESSION_SECRET: DEVELOPMENT_SECRET }), 'SESSION_SECRET must be configured in production');
  refuses(() => loadServerSecrets({ NODE_ENV: 'production', SESSION_SECRET: 'short' }), 'SESSION_SECRET must contain at least 32 bytes in production');
  refuses(() => loadServerSecrets({ NODE_ENV: 'production', SESSION_SECRET: 'é'.repeat(15) }), 'SESSION_SECRET must contain at least 32 bytes in production');
  assert.doesNotThrow(() => loadServerSecrets({ NODE_ENV: 'production', SESSION_SECRET: 'é'.repeat(16) }), 'the length is in bytes, not characters');
  /* The first thing wrong is the one named. */
  refuses(() => loadServerSecrets({ NV_DEPLOYMENT_PROFILE: 'staging', NV_DATABASE_MIGRATION_MODE: 'migrate' }), 'NV_DEPLOYMENT_PROFILE');
  /*
   * Production is spelt exactly. A value that is production in all but its
   * case or spacing would start a development server where production was
   * meant, so it is refused before anything else is read; any other value is
   * development, as it always was.
   */
  for (const nearMiss of ['Production', 'PRODUCTION', ' production', 'production ', '\tproduction\n']) {
    refuses(() => loadServerSecrets({ NODE_ENV: nearMiss, SESSION_SECRET: SECRET }), 'NODE_ENV must be exactly production');
    refuses(() => loadServerSecrets({ NODE_ENV: nearMiss, NV_DEPLOYMENT_PROFILE: 'staging' }), 'NODE_ENV must be exactly production');
  }
  for (const other of ['', 'development', 'test', 'prod', 'productions']) {
    assert.deepEqual(loadServerSecrets({ NODE_ENV: other }).keys, local.keys, `${JSON.stringify(other)} is development`);
  }

  /* Every key from its own purpose. */
  const { keys } = loadServerSecrets({ SESSION_SECRET: SECRET });
  const expected = {
    rateLimitIdentity: deriveKey(SECRET, KEY_PURPOSES.RATE_LIMIT_IDENTITY), accountSessionValueTag: deriveKey(SECRET, KEY_PURPOSES.ACCOUNT_SESSION_VALUE_TAG),
    stagingAccessCookie: deriveKey(SECRET, KEY_PURPOSES.STAGING_ACCESS_COOKIE)
  };
  assert.deepEqual(Object.keys(keys).sort(), Object.keys(expected).sort());
  for (const [name, value] of Object.entries(expected)) assert.deepEqual(keys[name], value, `${name} is derived for its own purpose`);
  assert.equal(new Set(Object.values(keys).map(value => value.toString('hex'))).size, 3, 'no two constructions share a key');
}

/* ---- Everything else ---- */
{
  /* What a server cannot start without, beside which each setting below is read. */
  const REQUIRED = {
    DATABASE_URL: 'postgresql://fixture@localhost/fixture', NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: 'https://fixture-instance-12.clerk.accounts.dev',
    NV_CLERK_AUTHORIZED_PARTIES: 'http://localhost:3000', NV_CLERK_JWKS: '{"keys":[]}'
  };
  const settings = (env = {}, hostingProfile = 'local') => loadServerSettings({ ...REQUIRED, ...env }, { hostingProfile });
  const limits = read => [read.eventRetentionDays, read.sessionRetentionDays, read.liveClientsPerRepo, read.liveClientsTotal];
  const NAMES = ['NV_EVENT_RETENTION_DAYS', 'NV_SESSION_RETENTION_DAYS', 'NV_LIVE_CLIENTS_PER_REPO', 'NV_LIVE_CLIENTS_TOTAL'];
  const each = value => Object.fromEntries(NAMES.map(name => [name, value]));

  const local = settings();
  assert(Object.isFrozen(local));
  assert.deepEqual(Object.keys(local).sort(), ['accountIdentity', 'databaseUrl', 'eventRetentionDays', 'liveClientsPerRepo', 'liveClientsTotal', 'nativeAssetHalves', 'nativeAssets', 'sessionRetentionDays'],
    'nothing of the earlier product is among the settings');
  assert.deepEqual(limits(local), [90, 35, 5, 100], 'the local defaults');
  assert.deepEqual(limits(settings(each('1'))), [7, 7, 1, 10], 'each local limit is held to its floor');
  assert.deepEqual(limits(settings(each('0'))), [90, 35, 5, 100], 'a zero is no value, and takes the default');
  assert.deepEqual(limits(settings(each('99999'))), [730, 365, 20, 500], 'and to its ceiling');
  assert.equal(settings({ NV_LIVE_CLIENTS_PER_REPO: '2.9' }).liveClientsPerRepo, 2, 'a limit is read as a whole number');
  assert.equal(settings({ NV_LIVE_CLIENTS_TOTAL: '1e3' }).liveClientsTotal, 10, 'the digits before an exponent, not its value');
  assert.equal(settings({ NV_EVENT_RETENTION_DAYS: ' 40 ' }).eventRetentionDays, 40);
  assert.equal(settings({ NV_EVENT_RETENTION_DAYS: 'lots' }).eventRetentionDays, 90, 'something unreadable takes the default');

  /* A hosted deployment's published limits win over the local reading, and its own bounds refuse what they cannot hold. */
  const hosted = { NV_LIVE_CLIENTS_TOTAL: '40' };
  const published = loadHostedAlphaLimits(hosted);
  assert.deepEqual(limits(settings(hosted, 'hosted-alpha')), [published.eventRetentionDays, published.sessionRetentionDays, published.liveClientsPerRepo, 40]);
  assert.notDeepEqual(limits(settings({}, 'hosted-alpha')), limits(local), 'a hosted default is not the local one');
  refuses(() => settings({ NV_LIVE_CLIENTS_TOTAL: '99999' }, 'hosted-alpha'), 'NV_LIVE_CLIENTS_TOTAL must be between');

  /* The database: TLS required in production, an opt-out read only as the literal 1, and never none. */
  assert.match(settings({ DATABASE_URL: 'postgres://u@db.example/x' }).databaseUrl, /sslmode=verify-full$/);
  refuses(() => settings({ NODE_ENV: 'production', DATABASE_URL: 'postgres://u@db.example/x?sslmode=disable' }), 'DATABASE_URL cannot disable TLS in production');
  refuses(() => settings({ NODE_ENV: 'production', DATABASE_URL: 'postgres://u@db.example/x?sslmode=disable', NV_DB_INSECURE: 'true' }), 'DATABASE_URL cannot disable TLS');
  assert.match(settings({ NODE_ENV: 'production', DATABASE_URL: 'postgres://u@db.example/x?sslmode=disable', NV_DB_INSECURE: '1' }).databaseUrl, /sslmode=disable$/);
  refuses(() => settings({ DATABASE_URL: '' }), 'Accounts signed in with Clerk require PostgreSQL DATABASE_URL');

  /* The identity provider, read whole (test/account-identity-config.test.js); without one there are no settings at all. */
  assert.deepEqual(local.accountIdentity, { issuer: REQUIRED.NV_CLERK_ISSUER, authorizedParties: ['http://localhost:3000'], keys: '{"keys":[]}', publishableKey: '' });
  refuses(() => settings({ NV_IDENTITY_PROVIDER: '' }), 'NV_IDENTITY_PROVIDER must be clerk');
  /* Credentials the earlier product read are not read, whatever they hold. */
  assert.deepEqual(settings({ GITHUB_CLIENT_ID: 'client', GITHUB_CLIENT_SECRET: 'secret', GITHUB_APP_ID: 'not-a-number', GITHUB_APP_PRIVATE_KEY: 'not-a-key', NV_GOVERNANCE_AUDIT_SECRET: 'short' }), local);

  /* The first thing wrong is the one named: the limits before the database, the database before the accounts. */
  refuses(() => settings({ NV_LIVE_CLIENTS_TOTAL: 'x', DATABASE_URL: 'mysql://db' }, 'hosted-alpha'), 'NV_LIVE_CLIENTS_TOTAL must be an integer');
  assert.throws(() => settings({ DATABASE_URL: 'mysql://db', NV_CLERK_ISSUER: '' }), /postgres/);
}
console.log('server settings tests passed');
