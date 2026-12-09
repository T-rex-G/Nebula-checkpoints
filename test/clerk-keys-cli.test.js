'use strict';

/*
 * The operator's key-set tool (ADR-102): what it prints, and the trust drift it catches before sign-ins fail
 * or a retired key goes on being trusted. Keys are compared by their RFC 7638
 * thumbprints, not their names. Nothing is fetched from the network.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { main, thumbprint, EXIT } = require('../scripts/clerk-keys.js');
const { createClerkTokenVerifier } = require('../apps/api/src/modules/identity-access/domain/clerk-session-token.ts');

const ISSUER = 'https://fixture-instance-12.clerk.accounts.dev';
const pairOf = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwkOf = (pair, kid) => ({ ...pair.publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' });
const pairs = { current: pairOf(), next: pairOf(), impostor: pairOf() };
const [current, next] = [jwkOf(pairs.current, 'ins_current'), jwkOf(pairs.next, 'ins_next')];
const impostor = jwkOf(pairs.impostor, 'ins_current');
const serving = keys => async (url, options) => {
  assert.equal(url, `${ISSUER}/.well-known/jwks.json`);
  assert.equal(options.redirect, 'error', 'a redirect is not followed to another host');
  return { ok: true, status: 200, text: async () => JSON.stringify({ keys }) };
};
const env = (keys, extra = {}) => ({ NV_CLERK_ISSUER: ISSUER, NV_CLERK_JWKS: JSON.stringify({ keys }), ...extra });
const DAY = 24 * 60 * 60 * 1000;
const NOW = Date.parse('2026-12-09T12:00:00Z');
const clock = { now: () => NOW };

process.exitCode = 1;
(async () => {
  /* RFC 7638: the thumbprint is of the canonical members only, so another spelling of the same key is the same key. */
  const canonical = crypto.createHash('sha256').update(JSON.stringify({ e: current.e, kty: 'RSA', n: current.n })).digest('base64url');
  assert.equal(thumbprint(current), canonical);
  assert.equal(thumbprint({ n: current.n, kty: 'RSA', e: current.e, kid: 'renamed', alg: 'RS256', use: 'sig' }), canonical, 'order, name and metadata do not change it');
  const paddedN = Buffer.concat([Buffer.from([0]), Buffer.from(current.n, 'base64url')]).toString('base64url');
  assert.equal(thumbprint({ ...current, n: paddedN }), canonical, 'nor does a leading zero byte in the modulus');
  assert.notEqual(thumbprint(impostor), canonical);

  const printed = await main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: serving([current]) });
  assert.deepEqual([printed.ok, printed.issuer, printed.kids], [true, ISSUER, ['ins_current']]);
  assert.deepEqual(printed.thumbprints, { ins_current: canonical });
  assert.deepEqual(JSON.parse(printed.value), { keys: [current] });

  /* Current: what is served is what is configured, key for key. */
  const healthy = await main(['check'], env([current]), { fetch: serving([current]), ...clock });
  assert.deepEqual([healthy.ok, healthy.status, healthy.exit], [true, 'current', EXIT.ok]);
  assert.deepEqual(healthy.served, [{ kid: 'ins_current', thumbprint: canonical }]);
  assert.deepEqual([healthy.missing, healthy.retired, healthy.mismatched], [[], [], []]);
  assert(!JSON.stringify(healthy).includes(current.n), 'the report names keys by kid and thumbprint, never their material');
  const respelled = { use: 'sig', n: paddedN, kid: 'ins_current', e: current.e, alg: 'RS256', kty: 'RSA' };
  const same = await main(['check'], env([next, respelled]), { fetch: serving([current, next]), ...clock });
  assert.deepEqual([same.ok, same.status], [true, 'current'], 'another order or spelling of the same keys is no alarm');

  /* Missing: the provider signs with a key the configuration does not hold, and every sign-in would be refused. */
  const rotated = await main(['check'], env([current]), { fetch: serving([current, next]), ...clock });
  assert.deepEqual([rotated.ok, rotated.status, rotated.exit, rotated.missing], [false, 'missing', EXIT.unhealthy, ['ins_next']]);

  /* The same kid with other key material is a mismatch, not a match. */
  const swapped = await main(['check'], env([current]), { fetch: serving([impostor]), ...clock });
  assert.deepEqual([swapped.ok, swapped.status, swapped.exit, swapped.mismatched], [false, 'mismatch', EXIT.unhealthy, ['ins_current']]);

  /* A configured key the provider no longer serves is unhealthy unless the owner approved an overlap, and only until it ends. */
  const retired = await main(['check'], env([current, next]), { fetch: serving([next]), ...clock });
  assert.deepEqual([retired.ok, retired.status, retired.exit, retired.retired], [false, 'retired', EXIT.unhealthy, ['ins_current']]);
  const until = new Date(NOW + 3 * DAY).toISOString();
  const overlap = await main(['check', '--overlap-until', until], env([current, next]), { fetch: serving([next]), ...clock });
  assert.deepEqual([overlap.ok, overlap.status, overlap.exit, overlap.overlapUntil], [true, 'overlap', EXIT.ok, until]);
  const lapsed = await main(['check', '--overlap-until', until], env([current, next]), { fetch: serving([next]), now: () => NOW + 4 * DAY });
  assert.deepEqual([lapsed.ok, lapsed.status, lapsed.exit], [false, 'overlap-expired', EXIT.unhealthy]);
  await assert.rejects(main(['check', '--overlap-until', new Date(NOW + 31 * DAY).toISOString()], env([current, next]), { fetch: serving([next]), ...clock }), /at most 30 days/);
  await assert.rejects(main(['check', '--overlap-until', 'next week'], env([current, next]), { fetch: serving([next]), ...clock }), /ISO 8601/);
  /* An approved overlap excuses a retired key and nothing else. */
  const both = await main(['check', '--overlap-until', until], env([current, next]), { fetch: serving([impostor, next]), ...clock });
  assert.deepEqual([both.ok, both.status], [false, 'mismatch']);

  /* Unreachable or malformed: the state is unknown, which is not healthy, and is told apart from unhealthy. */
  const down = await main(['check'], env([current]), { fetch: async () => ({ ok: false, status: 503, text: async () => '' }), ...clock });
  assert.deepEqual([down.ok, down.status, down.exit], [false, 'unreachable', EXIT.unknown]);
  assert.match(down.reason, /503/);
  const refused = await main(['check'], env([current]), { fetch: async () => { throw new TypeError('fetch failed'); }, ...clock });
  assert.deepEqual([refused.status, refused.exit], ['unreachable', EXIT.unknown]);
  const twice = await main(['check'], env([current]), { fetch: serving([current, current]), ...clock });
  assert.deepEqual([twice.status, twice.exit], ['invalid', EXIT.unknown]);
  assert.match(twice.reason, /twice/);
  const garbage = await main(['check'], env([current]), { fetch: async () => ({ ok: true, status: 200, text: async () => 'not json' }), ...clock });
  assert.deepEqual([garbage.status, garbage.exit], ['invalid', EXIT.unknown]);

  /* Emergency retirement is a configuration change: once a key is removed, a token it signed is refused at once. */
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const at = Math.floor(NOW / 1000);
  const head = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'ins_current' })}.${encode({ iss: ISSUER, azp: 'https://app.example', sub: 'user_fixtureAlpha', sid: 'sess_alpha1', iat: at - 1, nbf: at - 10, exp: at + 59, v: 2 })}`;
  const signed = `${head}.${crypto.sign('sha256', Buffer.from(head), pairs.current.privateKey).toString('base64url')}`;
  const options = { issuer: ISSUER, authorizedParties: ['https://app.example'], now: () => at };
  assert.equal(createClerkTokenVerifier({ ...options, keys: JSON.stringify({ keys: [current, next] }) }).verify(signed).subject, 'user_fixtureAlpha');
  assert.throws(() => createClerkTokenVerifier({ ...options, keys: JSON.stringify({ keys: [next] }) }).verify(signed), error => error.reason === 'unknown-key');

  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: 'https://clerk.nebula.example' }, { fetch: serving([current]) }), /development instance/);
  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: async () => ({ ok: false, status: 503, text: async () => '' }) }), /503/);
  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: serving([{ ...current, d: 'private' }]) }), /private key/);
  await assert.rejects(main(['print'], { NV_CLERK_ISSUER: ISSUER }, { fetch: async () => ({ ok: true, status: 200, text: async () => 'x'.repeat(70 * 1024) }) }), /larger/);
  await assert.rejects(main(['rotate'], { NV_CLERK_ISSUER: ISSUER }), /print or check/);
  await assert.rejects(main(['check', '--overlap'], env([current]), { fetch: serving([current]), ...clock }), /Unknown argument/);

  console.log('Clerk key-set tool checks passed');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exitCode = 1; });
