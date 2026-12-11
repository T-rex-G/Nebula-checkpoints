'use strict';

/* How a deployment names its identity provider for accounts (G1a, ADR-102), and every setting it refuses. */
const assert = require('node:assert/strict');
const { loadAccountIdentityConfig } = require('../apps/api/src/platform/config/config.ts');

const DATABASE = { databaseUrl: 'postgresql://fixture@localhost/fixture', alphaMode: 'off' };
const ISSUER = 'https://fixture-instance-12.clerk.accounts.dev';
const KEYS = '{"keys":[]}';
const good = { NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: 'https://nebula.fixture.test, http://localhost:3000', NV_CLERK_JWKS: KEYS };

/* Off unless named. */
for (const env of [{}, { NV_IDENTITY_PROVIDER: 'off' }, { NV_IDENTITY_PROVIDER: ' OFF ' }]) {
  assert.deepEqual(loadAccountIdentityConfig(env, {}), { enabled: false, provider: null, issuer: '', authorizedParties: [], keys: '', publishableKey: '' });
}
const on = loadAccountIdentityConfig(good, DATABASE);
assert.deepEqual([on.enabled, on.provider, on.issuer, on.authorizedParties, on.keys], [true, 'clerk', ISSUER, ['https://nebula.fixture.test', 'http://localhost:3000'], KEYS]);
const publishable = `pk_test_${Buffer.from('fixture-instance-12.clerk.accounts.dev$').toString('base64')}`;
assert.equal(loadAccountIdentityConfig({ ...good, NV_CLERK_PUBLISHABLE_KEY: publishable }, DATABASE).publishableKey, publishable);

for (const [env, options, pattern] of [
  [{ NV_IDENTITY_PROVIDER: 'auth0' }, DATABASE, /off or clerk/],
  [good, { alphaMode: 'off' }, /DATABASE_URL/],
  [good, { ...DATABASE, alphaMode: 'invite' }, /invitation alpha/],
  [{ ...good, NV_CLERK_ISSUER: '' }, DATABASE, /development instance/],
  [{ ...good, NV_CLERK_ISSUER: 'https://clerk.nebula.example' }, DATABASE, /development instance/],
  [{ ...good, NV_CLERK_ISSUER: `${ISSUER}/` }, DATABASE, /development instance/],
  [{ ...good, NV_CLERK_ISSUER: ISSUER.replace('https', 'http') }, DATABASE, /development instance/],
  [{ ...good, NV_CLERK_ISSUER: 'https://fixture.clerk.accounts.dev.attacker.example' }, DATABASE, /development instance/],
  [{ ...good, NV_CLERK_AUTHORIZED_PARTIES: '' }, DATABASE, /own origins/],
  [{ ...good, NV_CLERK_AUTHORIZED_PARTIES: 'https://nebula.fixture.test/app' }, DATABASE, /an origin/],
  [{ ...good, NV_CLERK_AUTHORIZED_PARTIES: 'nebula.fixture.test' }, DATABASE, /an origin/],
  [{ ...good, NV_CLERK_JWKS: '' }, DATABASE, /JSON Web Key Set/],
  [{ ...good, NV_CLERK_PUBLISHABLE_KEY: `pk_test_${Buffer.from('other.clerk.accounts.dev$').toString('base64')}` }, DATABASE, /own publishable key/],
  [{ ...good, NV_CLERK_PUBLISHABLE_KEY: `pk_live_${Buffer.from('fixture-instance-12.clerk.accounts.dev$').toString('base64')}` }, DATABASE, /own publishable key/]
]) {
  assert.throws(() => loadAccountIdentityConfig(env, options), pattern);
}

console.log('account identity configuration checks passed');
