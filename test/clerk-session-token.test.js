'use strict';

/*
 * The Clerk session token verifier: what it accepts, and every way a token
 * it must not accept is refused. Keys are generated here; nothing is fetched.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  ClerkTokenError, clerkKeyset, createClerkTokenVerifier, canonicalOrigin, CLERK_CLOCK_SKEW_SECONDS, CLERK_TOKEN_MAX_LIFETIME_SECONDS
} = require('../apps/api/src/modules/identity-access/domain/clerk-session-token.ts');

const ISSUER = 'https://fixture-instance-12.clerk.accounts.dev';
const ORIGIN = 'https://nebula.fixture.test';
const NOW = 1_900_000_000;
const pair = (bits = 2048) => crypto.generateKeyPairSync('rsa', { modulusLength: bits });
const jwkOf = (publicKey, kid, extra = {}) => ({ ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig', ...extra });
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');

const current = pair();
const next = pair(3072);
const stranger = pair();
const claims = (extra = {}) => ({
  iss: ISSUER, azp: ORIGIN, sub: 'user_2fixtureAccount', sid: 'sess_2fixtureSession', iat: NOW - 2, nbf: NOW - 12, exp: NOW + 58, v: 2, fva: [0, -1], ...extra
});
function sign(payload, { key = current.privateKey, header = { alg: 'RS256', typ: 'JWT', kid: 'ins_current' } } = {}) {
  const head = `${encode(header)}.${encode(payload)}`;
  return `${head}.${crypto.sign('sha256', Buffer.from(head), key).toString('base64url')}`;
}
const keys = { keys: [jwkOf(current.publicKey, 'ins_current'), jwkOf(next.publicKey, 'ins_next')] };
const verifier = createClerkTokenVerifier({ issuer: ISSUER, authorizedParties: [ORIGIN, 'http://localhost:3000'], keys, now: () => NOW });
const refused = (token, reason, message) => assert.throws(() => verifier.verify(token), error => {
  assert(error instanceof ClerkTokenError, `${message}: ${error && error.message}`);
  assert.equal(error.reason, reason, message);
  assert.equal(error.code, 'ACCOUNT_TOKEN_INVALID');
  assert.equal(error.status, 401);
  assert(!/user_|sess_|fixture/.test(error.message), 'the refusal tells the person nothing about the token');
  return true;
}, message);

/* 1. A token the instance signed, for this deployment, now. */
assert.deepEqual(verifier.verify(sign(claims())), {
  authority: 'fixture-instance-12.clerk.accounts.dev', subject: 'user_2fixtureAccount', providerSession: 'sess_2fixtureSession',
  tokenExpiresAt: NOW + 58, issuedAt: NOW - 2, authorizedParty: ORIGIN
});
assert.equal(verifier.verify(sign(claims({ azp: 'http://localhost:3000' }))).authorizedParty, 'http://localhost:3000');
assert.equal(verifier.verify(sign(claims({ sts: 'active' }))).subject, 'user_2fixtureAccount');
assert.deepEqual(verifier.keyIds, ['ins_current', 'ins_next']);

/* 2. Rotation: either configured key verifies its own tokens; a key that is not configured is refused, never fetched. */
assert.equal(verifier.verify(sign(claims(), { key: next.privateKey, header: { alg: 'RS256', kid: 'ins_next' } })).subject, 'user_2fixtureAccount', 'a 3072-bit key of the set verifies');
refused(sign(claims(), { key: stranger.privateKey, header: { alg: 'RS256', kid: 'ins_unknown' } }), 'unknown-key', 'a kid outside the set');
refused(sign(claims(), { key: stranger.privateKey }), 'signature', 'a known kid signed by another key');
refused(sign(claims(), { key: next.privateKey }), 'signature', 'one configured key passing as the other');
refused(sign(claims(), { header: { alg: 'RS256' } }), 'unknown-key', 'no kid');
const rotated = createClerkTokenVerifier({ issuer: ISSUER, authorizedParties: [ORIGIN], keys: { keys: [jwkOf(next.publicKey, 'ins_next')] }, now: () => NOW });
assert.throws(() => rotated.verify(sign(claims())), error => error.reason === 'unknown-key', 'once the old key leaves the set its tokens are refused');

/* 3. The header: RS256 alone, and no key or key location carried in the token. */
refused(sign(claims(), { header: { alg: 'none', kid: 'ins_current' } }), 'algorithm', 'alg none');
refused(`${encode({ alg: 'none', kid: 'ins_current' })}.${encode(claims())}.`, 'malformed', 'an unsigned token');
const secret = current.publicKey.export({ format: 'pem', type: 'spki' });
const hsHead = `${encode({ alg: 'HS256', kid: 'ins_current' })}.${encode(claims())}`;
refused(`${hsHead}.${crypto.createHmac('sha256', secret).update(hsHead).digest('base64url')}`, 'algorithm', 'the public key used as an HMAC secret');
refused(sign(claims(), { header: { alg: 'RS512', kid: 'ins_current' } }), 'algorithm', 'another RSA algorithm');
refused(sign(claims(), { header: { alg: 'PS256', kid: 'ins_current' } }), 'algorithm', 'PSS');
refused(sign(claims(), { header: { alg: 'RS256', kid: 'ins_current', jwk: jwkOf(stranger.publicKey, 'x') } }), 'header', 'a key carried in the header');
refused(sign(claims(), { header: { alg: 'RS256', kid: 'ins_current', jku: 'https://attacker.example/jwks.json' } }), 'header', 'a key URL');
refused(sign(claims(), { header: { alg: 'RS256', kid: 'ins_current', x5u: 'https://attacker.example/cert' } }), 'header', 'a certificate URL');
refused(sign(claims(), { header: { alg: 'RS256', kid: 'ins_current', crit: ['b64'] } }), 'header', 'a critical extension');
refused(sign(claims(), { header: { alg: 'RS256', kid: 'ins_current', typ: 'at+jwt' } }), 'header', 'another token type');

/* 4. A token changed after signing. */
const genuine = sign(claims());
const [h, , s] = genuine.split('.');
refused(`${h}.${encode(claims({ sub: 'user_2someoneElse' }))}.${s}`, 'signature', 'another subject under the same signature');
refused(`${h}.${encode(claims({ exp: NOW + 3600 }))}.${s}`, 'signature', 'a later expiry under the same signature');

/* 5. The issuer, exactly. */
refused(sign(claims({ iss: 'https://other-instance.clerk.accounts.dev' })), 'issuer', 'another instance');
refused(sign(claims({ iss: `${ISSUER}/` })), 'issuer', 'the issuer with a trailing slash');
refused(sign(claims({ iss: ISSUER.replace('https', 'http') })), 'issuer', 'the issuer over http');
refused(sign(claims({ iss: undefined })), 'issuer', 'no issuer');

/* 6. The authorized party: required, and one of the deployment's origins. */
refused(sign(claims({ azp: undefined })), 'authorized-party', 'no authorized party');
refused(sign(claims({ azp: 'https://attacker.example' })), 'authorized-party', 'a token minted for another site');
refused(sign(claims({ azp: `${ORIGIN}/` })), 'authorized-party', 'the origin with a path');
refused(sign(claims({ azp: 'https://NEBULA.fixture.test' })), 'authorized-party', 'the origin spelled otherwise than a browser sends it');
refused(sign(claims({ azp: ['https://nebula.fixture.test'] })), 'authorized-party', 'a list');

/* 7. Time: inside its lifetime, a few seconds' allowance, and a short lifetime. */
refused(sign(claims({ exp: NOW - CLERK_CLOCK_SKEW_SECONDS, iat: NOW - 60 })), 'expired', 'expired beyond the allowance');
assert.equal(verifier.verify(sign(claims({ exp: NOW - CLERK_CLOCK_SKEW_SECONDS + 1, iat: NOW - 59 }))).subject, 'user_2fixtureAccount', 'expired within the allowance');
refused(sign(claims({ nbf: NOW + CLERK_CLOCK_SKEW_SECONDS + 1, iat: NOW, exp: NOW + 60 })), 'not-yet-valid', 'not yet valid');
refused(sign(claims({ nbf: undefined, iat: NOW + CLERK_CLOCK_SKEW_SECONDS + 1, exp: NOW + 60 })), 'not-yet-valid', 'issued in the future');
refused(sign(claims({ iat: NOW - 2, exp: NOW - 2 + CLERK_TOKEN_MAX_LIFETIME_SECONDS + 1 })), 'lifetime', 'a lifetime longer than a session token has');
refused(sign(claims({ exp: NOW - 2 })), 'lifetime', 'expiring when issued');
refused(sign(claims({ exp: String(NOW + 58) })), 'malformed', 'a time as text');
refused(sign(claims({ iat: undefined })), 'malformed', 'no issue time');
refused(sign(claims({ nbf: 1.5 })), 'malformed', 'a fractional time');

/* 8. Who and which session; nothing pending, nobody acting as somebody. */
refused(sign(claims({ sub: '12345' })), 'subject', 'a subject that is not a Clerk user id');
refused(sign(claims({ sub: 'user_' })), 'subject');
refused(sign(claims({ sub: 'user_a/../b' })), 'subject');
refused(sign(claims({ sid: undefined })), 'session', 'a token bound to no session');
refused(sign(claims({ sid: 'session_1' })), 'session');
refused(sign(claims({ sts: 'pending' })), 'status', 'a session pending a step at the provider');
refused(sign(claims({ act: { sub: 'user_2operator', iss: 'https://dashboard.clerk.com' } })), 'actor', 'an impersonated session');

/* 8a. Explicit typing (RFC 8725 sections 3.11-3.12): only a session token of version 2 is one; another kind the instance signs with the same key is refused. */
refused(sign(claims({ v: undefined })), 'token-class', 'a token that does not say it is a session token');
refused(sign(claims({ v: 1 })), 'token-class', 'a session token of the retired version');
refused(sign(claims({ v: '2' })), 'token-class', 'a version as text');
refused(sign(claims({ aud: 'https://api.example' })), 'token-class', 'a token addressed to an audience, as an access token is');
refused(sign(claims({ client_id: 'client_fixture', scope: 'profile' })), 'token-class', 'an OAuth access token');
refused(sign(claims({ sid: undefined, v: undefined, jti: 'template' })), 'session', 'a JWT template\'s token, which carries no session');
refused(sign(claims(), { header: { alg: 'RS256', typ: 'at+jwt', kid: 'ins_current' } }), 'header', 'a token typed as an access token');

/* 8b. One token, one spelling: a signature whose last character carries unused bits is refused in any other spelling. */
{
  const small = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const narrow = createClerkTokenVerifier({ issuer: ISSUER, authorizedParties: [ORIGIN], keys: { keys: [jwkOf(small.publicKey, 'ins_small')] }, now: () => NOW });
  const genuineSmall = sign(claims(), { key: small.privateKey, header: { alg: 'RS256', kid: 'ins_small' } });
  assert.equal(narrow.verify(genuineSmall).subject, 'user_2fixtureAccount');
  const [hs, ps, ss] = genuineSmall.split('.');
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const twins = [...alphabet].filter(c => c !== ss.at(-1)).map(c => ss.slice(0, -1) + c).filter(t => Buffer.from(t, 'base64url').equals(Buffer.from(ss, 'base64url')));
  assert(twins.length > 0, 'a 2048-bit signature has other spellings of the same bytes');
  for (const twin of twins) {
    assert.throws(() => narrow.verify(`${hs}.${ps}.${twin}`), error => error.reason === 'malformed', 'another spelling of the same signature is not another token');
  }
  const padded = genuine.split('.');
  assert.throws(() => verifier.verify(`${padded[0]}.${padded[1]}=.${padded[2]}`), error => error.reason === 'malformed');
}

/* 9. What is not a token at all. */
for (const value of [undefined, null, 42, '', 'a.b', 'a.b.c.d', `${'a'.repeat(8193)}`, `${encode({ alg: 'RS256' })}.${'!'}.sig`, `x.${encode(claims())}.sig`, `${encode([1])}.${encode(claims())}.sig`]) {
  refused(value, 'malformed', `not a token: ${String(value).slice(0, 20)}`);
}

/* 10. The key set and the configuration are refused when they could not verify safely. */
const small = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
for (const [set, pattern] of [
  [{ keys: [] }, /one to eight/],
  [{ keys: [jwkOf(small.publicKey, 'small')] }, /1024 bits/],
  [{ keys: [jwkOf(current.publicKey, 'same'), jwkOf(next.publicKey, 'same')] }, /twice/],
  [{ keys: [{ ...ec.publicKey.export({ format: 'jwk' }), kid: 'ec' }] }, /not an RSA key/],
  [{ keys: [jwkOf(current.publicKey, 'enc', { use: 'enc' })] }, /not a signing key/],
  [{ keys: [jwkOf(current.publicKey, 'hs', { alg: 'HS256' })] }, /not for RS256/],
  [{ keys: [{ ...current.privateKey.export({ format: 'jwk' }), kid: 'private' }] }, /private key/],
  [{ keys: [jwkOf(current.publicKey, undefined)] }, /kid/],
  ['not json', /JSON/]
]) {
  assert.throws(() => clerkKeyset(set), pattern);
}
assert.equal(clerkKeyset(JSON.stringify(keys)).size, 2, 'the key set may be given as the JSON the instance serves');
assert.throws(() => createClerkTokenVerifier({ issuer: 'http://fixture.clerk.accounts.dev', authorizedParties: [ORIGIN], keys }), /https origin/);
assert.throws(() => createClerkTokenVerifier({ issuer: `${ISSUER}/`, authorizedParties: [ORIGIN], keys }), /https origin/);
assert.throws(() => createClerkTokenVerifier({ issuer: ISSUER, authorizedParties: [], keys }), /authorized party/);
assert.throws(() => createClerkTokenVerifier({ issuer: ISSUER, authorizedParties: ['https://nebula.fixture.test/app'], keys }), /an origin/);
assert.equal(canonicalOrigin('https://Nebula.Fixture.test'), 'https://nebula.fixture.test');
assert.equal(canonicalOrigin('javascript:alert(1)'), null);

console.log('Clerk session token verifier checks passed');
