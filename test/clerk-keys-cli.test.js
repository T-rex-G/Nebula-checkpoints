'use strict';

/* The operator's key-set tool: what it prints, and a rotation it catches before sign-ins fail. Nothing is fetched from the network. */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { main } = require('../scripts/clerk-keys.js');

const ISSUER = 'https://fixture-instance-12.clerk.accounts.dev';
const jwk = kid => ({ ...crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' });
const [current, next] = [jwk('ins_current'), jwk('ins_next')];
const serving = keys => async (url, options) => {
  assert.equal(url, `${ISSUER}/.well-known/jwks.json`);
  assert.equal(options.redirect, 'error', 'a redirect is not followed to another host');
  return { ok: true, status: 200, text: async () => JSON.stringify({ keys }) };
};

process.exitCode = 1;
(async () => {
  const printed = await main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: serving([current]) });
  assert.deepEqual([printed.ok, printed.issuer, printed.kids], [true, ISSUER, ['ins_current']]);
  assert.deepEqual(JSON.parse(printed.value), { keys: [current] });

  const configured = JSON.stringify({ keys: [current] });
  assert.deepEqual(await main(['check'], { NV_CLERK_ISSUER: ISSUER, NV_CLERK_JWKS: configured }, { fetch: serving([current]) }),
    { ok: true, issuer: ISSUER, served: ['ins_current'], configured: ['ins_current'], missing: [], retired: [] });
  /* The provider starts signing with a new key the configuration does not hold: caught. */
  const rotated = await main(['check'], { NV_CLERK_ISSUER: ISSUER, NV_CLERK_JWKS: configured }, { fetch: serving([next]) });
  assert.deepEqual([rotated.ok, rotated.missing, rotated.retired], [false, ['ins_next'], ['ins_current']]);
  /* Both configured during the overlap: fine, and the old one is named for removal once it is no longer served. */
  const both = JSON.stringify({ keys: [current, next] });
  const overlap = await main(['check'], { NV_CLERK_ISSUER: ISSUER, NV_CLERK_JWKS: both }, { fetch: serving([next]) });
  assert.deepEqual([overlap.ok, overlap.missing, overlap.retired], [true, [], ['ins_current']]);

  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: 'https://clerk.nebula.example' }, { fetch: serving([current]) }), /development instance/);
  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: async () => ({ ok: false, status: 503, text: async () => '' }) }), /503/);
  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: serving([{ ...current, d: 'private' }]) }), /private key/);
  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: async () => ({ ok: true, status: 200, text: async () => 'x'.repeat(70 * 1024) }) }), /larger/);
  await assert.rejects(main(['rotate'], { NV_CLERK_ISSUER: ISSUER }), /print or check/);

  console.log('Clerk key-set tool checks passed');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exitCode = 1; });
