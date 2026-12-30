'use strict';

const assert = require('assert');
const crypto = require('crypto');

const {
  DERIVED_KEY_BYTES,
  HKDF_SALT,
  KEY_PURPOSES,
  deriveKey
} = require('../apps/api/src/platform/crypto/key-derivation.ts');

const SECRET = 'derivation-test-secret-0123456789abcdef0123456789';
const purposes = Object.values(KEY_PURPOSES);

assert.strictEqual(DERIVED_KEY_BYTES, 32);
assert.strictEqual(purposes.length, 3, 'every keyed construction in the server has a purpose: the rate limit, the account session and the staging boundary');
assert.strictEqual(new Set(purposes).size, purposes.length, 'purpose labels must be distinct');

/*
 * The property that matters: distinct purposes yield independent keys from one
 * secret. Without it a value produced under one purpose could be verified under
 * another, which is the confusion the shared key allowed.
 */
const derived = purposes.map(purpose => deriveKey(SECRET, purpose));
for (const key of derived) {
  assert(Buffer.isBuffer(key), 'deriveKey must return raw bytes');
  assert.strictEqual(key.length, DERIVED_KEY_BYTES, 'AES-256-GCM requires exactly 32 bytes');
}
assert.strictEqual(
  new Set(derived.map(key => key.toString('hex'))).size,
  purposes.length,
  'each purpose must produce a distinct key'
);
for (const purpose of purposes) {
  assert.notStrictEqual(deriveKey(SECRET, purpose).toString('hex'),
    crypto.createHash('sha256').update(SECRET).digest('hex'),
    `${purpose} must not reproduce the previous shared sha256(SECRET) key`);
}

/* Derivation is deterministic, or a restart would invalidate every live token. */
for (const purpose of purposes) {
  assert.strictEqual(deriveKey(SECRET, purpose).toString('hex'), deriveKey(SECRET, purpose).toString('hex'));
}

/* A different input secret must move every derived key. */
const other = `${SECRET}-other`;
for (const purpose of purposes) {
  assert.notStrictEqual(deriveKey(SECRET, purpose).toString('hex'), deriveKey(other, purpose).toString('hex'),
    `${purpose} must depend on the input secret`);
}

/* Match the HKDF contract exactly, so the derivation cannot drift silently. */
for (const purpose of purposes) {
  assert.strictEqual(
    deriveKey(SECRET, purpose).toString('hex'),
    Buffer.from(crypto.hkdfSync('sha256', SECRET, HKDF_SALT, `nebulaverse-x/${purpose}`, 32)).toString('hex'),
    `${purpose} must derive through HKDF-SHA256 with its own info label`
  );
}

/*
 * Known answers. The salt and the info labels are part of every key this
 * server has ever derived: another value derives other keys, so every session
 * ends. They keep the product's earlier name for that reason (ADR-098). These
 * answers were recorded when each purpose was added, and fail on any change to
 * the salt, a label, the hash or the length.
 */
assert.strictEqual(HKDF_SALT, 'nebulaverse-x/hkdf/v1');
assert.strictEqual(deriveKey(SECRET, KEY_PURPOSES.RATE_LIMIT_IDENTITY).toString('hex'),
  'ec191f3e83199c06ecae159ed23696d03faf22be8d0bc27bcf4aa51777dbac5c', 'the rate limit identity key');
assert.strictEqual(deriveKey(SECRET, KEY_PURPOSES.STAGING_ACCESS_COOKIE).toString('hex'),
  'bfa12ced2061f65c4d57e7af7485e9cf385d882a94ae124b1ad9aeae9e187d80', 'the staging access cookie key (ADR-103)');
assert.strictEqual(deriveKey(SECRET, KEY_PURPOSES.ACCOUNT_SESSION_VALUE_TAG).toString('hex'),
  '6dae7c78016e938f9669a1dc2a06045dad57a7a7f7670f33d3c80ba3faa6ffba', 'the account session value tag key (ADR-105)');

/* Reject inputs that would silently produce a usable but wrong key. */
assert.throws(() => deriveKey('', KEY_PURPOSES.RATE_LIMIT_IDENTITY), /non-empty secret/);
assert.throws(() => deriveKey(null, KEY_PURPOSES.RATE_LIMIT_IDENTITY), /non-empty secret/);
assert.throws(() => deriveKey(Buffer.from(SECRET), KEY_PURPOSES.RATE_LIMIT_IDENTITY), /non-empty secret/);
assert.throws(() => deriveKey(SECRET, 'not-a-declared-purpose'), /Unknown key derivation purpose/);
assert.throws(() => deriveKey(SECRET, ''), /Unknown key derivation purpose/);
assert.throws(() => deriveKey(SECRET, KEY_PURPOSES.RATE_LIMIT_IDENTITY, 8), /between 16 and 64 bytes/);
assert.throws(() => deriveKey(SECRET, KEY_PURPOSES.RATE_LIMIT_IDENTITY, 65), /between 16 and 64 bytes/);
assert.throws(() => deriveKey(SECRET, KEY_PURPOSES.RATE_LIMIT_IDENTITY, 32.5), /between 16 and 64 bytes/);

/*
 * The server must not reintroduce a shared key: that the composition root
 * makes no keyed construction of its own -- every key is one of these,
 * derived for its purpose -- is test/composition-root.test.js's, over the
 * root's syntax tree.
 */

console.log('key derivation tests passed');
