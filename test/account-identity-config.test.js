'use strict';

/*
 * How a deployment names its identity provider for accounts (G1a, ADR-102),
 * and every setting it refuses. No provider, or another, is the first of them:
 * there is no other way to run this server.
 */
const assert = require('node:assert/strict');
const { loadAccountIdentityConfig, requireIdentityProvider } = require('../apps/api/src/platform/config/config.ts');

const DATABASE = { databaseUrl: 'postgresql://fixture@localhost/fixture' };
const ISSUER = 'https://fixture-instance-12.clerk.accounts.dev';
const KEYS = '{"keys":[]}';
const good = { NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: 'https://nebula.fixture.test, http://localhost:3000', NV_CLERK_JWKS: KEYS };

/* One sentence, naming the setting, whatever else is wrong and wherever it runs. */
const SENTENCE = 'NV_IDENTITY_PROVIDER must be clerk: this server runs the account workspace, and an account signs in with Clerk.';
for (const named of [undefined, '', ' ', 'off', 'github', 'auth0', 'clerk2']) {
  for (const NODE_ENV of ['production', 'development', undefined]) {
    const env = { ...good, NODE_ENV, NV_IDENTITY_PROVIDER: named, NV_CLERK_ISSUER: '', GITHUB_CLIENT_ID: 'client', GITHUB_CLIENT_SECRET: 'secret', NV_ALPHA_ACCESS_MODE: 'invite' };
    assert.throws(() => requireIdentityProvider(env), { message: SENTENCE }, String(named));
    assert.throws(() => loadAccountIdentityConfig(env, {}), { message: SENTENCE }, String(named));
  }
}
for (const named of ['clerk', ' Clerk ']) assert.doesNotThrow(() => requireIdentityProvider({ NV_IDENTITY_PROVIDER: named }));
assert.deepEqual(loadAccountIdentityConfig(good, DATABASE), { issuer: ISSUER, authorizedParties: ['https://nebula.fixture.test', 'http://localhost:3000'], keys: KEYS, publishableKey: '' });
for (const mode of ['off', ' OFF ', '']) assert.doesNotThrow(() => loadAccountIdentityConfig({ ...good, NV_ALPHA_ACCESS_MODE: mode }, DATABASE), 'an invitation gate said to be off is off');
const publishable = `pk_test_${Buffer.from('fixture-instance-12.clerk.accounts.dev$').toString('base64')}`;
assert.equal(loadAccountIdentityConfig({ ...good, NV_CLERK_PUBLISHABLE_KEY: publishable }, DATABASE).publishableKey, publishable);

for (const [env, options, pattern] of [
  [good, {}, /DATABASE_URL/],
  [good, { databaseUrl: ' ' }, /DATABASE_URL/],
  [{ ...good, NV_ALPHA_ACCESS_MODE: 'invite' }, DATABASE, /NV_ALPHA_ACCESS_MODE must be off or unset: this server has no invitation gate/],
  [{ ...good, NV_ALPHA_ACCESS_MODE: 'open' }, DATABASE, /NV_ALPHA_ACCESS_MODE/],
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
