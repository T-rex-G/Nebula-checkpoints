'use strict';

const assert = require('assert');
const { KEY_PURPOSES, deriveKey } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const { IDENTITY_KINDS, MAX_IDENTITY_BYTES, rateLimitIdentity, rateLimitKey } = require('../apps/api/src/platform/rate-limit/rate-limit-identity.ts');

const hmacKey = deriveKey('rate-limit-identity-test-secret-0123456789abcdef', KEY_PURPOSES.RATE_LIMIT_IDENTITY);

function keyFor(address = '198.51.100.7', namespace = 'api') {
  return rateLimitIdentity({ address, hmacKey, namespace });
}

/* A request nobody vouched for is its address, and addresses stay independent. */
{
  const one = keyFor();
  assert.strictEqual(one.kind, IDENTITY_KINDS.ADDRESS);
  assert.strictEqual(one.key, keyFor().key);
  assert.notStrictEqual(one.key, keyFor('203.0.113.9').key);
}

/* A request with no address shares one bucket, never a private allowance. */
{
  const unattributed = keyFor('');
  assert.strictEqual(unattributed.kind, IDENTITY_KINDS.UNATTRIBUTED);
  assert.strictEqual(
    unattributed.key,
    rateLimitIdentity({ hmacKey, namespace: 'api' }).key,
    'an absent address and a blank one are the same non-identity'
  );
  assert.notStrictEqual(unattributed.key, keyFor().key);
}

/* Namespaces keep separate limiters apart, so the API budget is not the webhook budget. */
{
  const api = keyFor('198.51.100.7', 'api');
  const webhook = keyFor('198.51.100.7', 'webhook');
  assert.notStrictEqual(api.key, webhook.key);
  assert.strictEqual(api.key.startsWith('api:'), true);
  assert.strictEqual(webhook.key.startsWith('webhook:'), true);
}

/* The map holds a digest, never the address that produced it. */
assert.strictEqual(keyFor().key.includes('198.51.100.7'), false, 'a bucket key must not carry an address');

/* Derivation is keyed: the same identity under a different secret is a different bucket. */
{
  const other = deriveKey('a-different-secret-0123456789abcdef-0123', KEY_PURPOSES.RATE_LIMIT_IDENTITY);
  assert.notStrictEqual(keyFor().key, rateLimitIdentity({ address: '198.51.100.7', hmacKey: other, namespace: 'api' }).key);
}

/*
 * An address is counted as its network (ADR-105): an IPv4 client however its socket spelled it, and every address of an
 * IPv6 /64 as one. A caller cannot open a second allowance by changing the spelling or by moving within its own subnet.
 */
{
  assert.strictEqual(keyFor('::ffff:198.51.100.7').key, keyFor('198.51.100.7').key);
  assert.strictEqual(keyFor('2001:db8:1:2::1').key, keyFor('2001:db8:1:2:ffff::9').key);
  assert.notStrictEqual(keyFor('2001:db8:1:2::1').key, keyFor('2001:db8:1:3::1').key);
  assert.strictEqual(keyFor('not-an-address').kind, IDENTITY_KINDS.UNATTRIBUTED, 'a forwarded value that is no address is nobody in particular');
}

/* The other kinds: every part named, each kind its own space, keyed, and never the identity itself. */
{
  const keyOf = (kind, parts, namespace = 'api') => rateLimitKey({ kind, parts, hmacKey, namespace });
  const principal = '44444444-4444-4444-8444-444444444444';
  const made = keyOf(IDENTITY_KINDS.PRINCIPAL, [principal]);
  assert.match(made, /^api:principal:[A-Za-z0-9_-]{32}$/);
  assert(!made.includes(principal));
  assert.notStrictEqual(made, keyOf(IDENTITY_KINDS.SUBJECT, [principal]), 'a principal and a subject never share a key');
  assert.notStrictEqual(keyOf(IDENTITY_KINDS.SUBJECT, ['clerk', 'a|b', 'c']), keyOf(IDENTITY_KINDS.SUBJECT, ['clerk', 'a', 'b|c']), 'parts are length-prefixed');
  assert.notStrictEqual(made, keyOf(IDENTITY_KINDS.PRINCIPAL, [principal], 'webhook'));
  for (const parts of [[], [''], ['  '], [principal, ''], [null], ['x'.repeat(MAX_IDENTITY_BYTES + 1)]]) {
    assert.throws(() => keyOf(IDENTITY_KINDS.PRINCIPAL, parts), /names every part/, JSON.stringify(parts));
  }
  assert.throws(() => keyOf('invented', ['x']), /known kind/);
}

/* Misconfiguration fails loudly rather than collapsing every caller into one bucket. */
assert.throws(() => rateLimitIdentity({ address: '1.2.3.4', namespace: 'api' }), /derived HMAC key/);
assert.throws(() => rateLimitIdentity({ address: '1.2.3.4', hmacKey, namespace: '' }), /namespace/);

console.log('rate-limit-identity: ok');
