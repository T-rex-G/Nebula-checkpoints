'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const {
  DERIVED_KEY_BYTES,
  HKDF_SALT,
  KEY_PURPOSES,
  deriveKey,
  deriveSecret
} = require('../apps/api/src/platform/crypto/key-derivation.ts');

const SECRET = 'derivation-test-secret-0123456789abcdef0123456789';
const purposes = Object.values(KEY_PURPOSES);

assert.strictEqual(DERIVED_KEY_BYTES, 32);
assert(purposes.length >= 8, 'every keyed construction in the server must have a purpose');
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
  assert.notStrictEqual(deriveSecret(SECRET, purpose), SECRET,
    `${purpose} must not fall back to the raw secret`);
}

/* Derivation is deterministic, or a restart would invalidate every live token. */
for (const purpose of purposes) {
  assert.strictEqual(deriveKey(SECRET, purpose).toString('hex'), deriveKey(SECRET, purpose).toString('hex'));
  assert.strictEqual(deriveSecret(SECRET, purpose), deriveSecret(SECRET, purpose));
}

/* A different input secret must move every derived key. */
const other = `${SECRET}-other`;
for (const purpose of purposes) {
  assert.notStrictEqual(deriveKey(SECRET, purpose).toString('hex'), deriveKey(other, purpose).toString('hex'),
    `${purpose} must depend on the input secret`);
}

/*
 * deriveSecret exists because the token modules coerce their secret with
 * String(). Raw bytes through that coercion decode as UTF-8 with invalid
 * sequences replaced, so distinct keys can collapse onto the same string. Prove
 * the textual form survives coercion intact and stays distinct per purpose.
 */
const textual = purposes.map(purpose => deriveSecret(SECRET, purpose));
assert.strictEqual(new Set(textual).size, purposes.length, 'textual keys must stay distinct');
for (const value of textual) {
  assert.match(value, /^[A-Za-z0-9_-]+$/, 'a textual key must be base64url');
  assert.strictEqual(String(value), value, 'a textual key must survive String() unchanged');
  assert.strictEqual(Buffer.from(value, 'base64url').length, DERIVED_KEY_BYTES);
}
const rawCoerced = purposes.map(purpose => String(deriveKey(SECRET, purpose)));
for (const value of rawCoerced) {
  assert.notStrictEqual(Buffer.byteLength(value, 'utf8'), DERIVED_KEY_BYTES,
    'coercing raw derived bytes must be observably lossy, which is why deriveSecret exists');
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
 * server has ever derived: another value derives other keys, so every stored
 * provider token becomes unreadable and every session ends. They keep the
 * product's earlier name for that reason (ADR-098). These answers were
 * recorded from the derivation unchanged since the baseline, and fail on any
 * change to the salt, a label, the hash or the length.
 */
assert.strictEqual(HKDF_SALT, 'nebulaverse-x/hkdf/v1');
assert.strictEqual(purposes.length, 15);
assert.strictEqual(deriveKey(SECRET, KEY_PURPOSES.SESSION_CONTENT).toString('hex'),
  '76ebbbfc5985b370520be6f3b6cf2c481c998fdccff9e949dd4a17fb7cc94384');
/* The thirteen purposes of the baseline derive exactly what they always have; a purpose added later is pinned on its own. */
const baselinePurposes = purposes.filter(purpose => purpose !== KEY_PURPOSES.STAGING_ACCESS_COOKIE && purpose !== KEY_PURPOSES.ACCOUNT_SESSION_VALUE_TAG);
assert.strictEqual(baselinePurposes.length, 13);
const everyKey = baselinePurposes.map(purpose => `${purpose}:${deriveKey(SECRET, purpose).toString('hex')}`).join('\n');
assert.strictEqual(crypto.createHash('sha256').update(everyKey).digest('hex'),
  '595cf04e5904bb7667c913871fe530d33622718fd543bcaccae356f1b8088c0a', 'every purpose derives the key it always has');
assert.strictEqual(deriveKey(SECRET, KEY_PURPOSES.STAGING_ACCESS_COOKIE).toString('hex'),
  'bfa12ced2061f65c4d57e7af7485e9cf385d882a94ae124b1ad9aeae9e187d80', 'the staging access cookie key (ADR-103)');
assert.strictEqual(deriveKey(SECRET, KEY_PURPOSES.ACCOUNT_SESSION_VALUE_TAG).toString('hex'),
  '6dae7c78016e938f9669a1dc2a06045dad57a7a7f7670f33d3c80ba3faa6ffba', 'the account session value tag key (ADR-105)');

/* Reject inputs that would silently produce a usable but wrong key. */
assert.throws(() => deriveKey('', KEY_PURPOSES.CSRF_TOKEN), /non-empty secret/);
assert.throws(() => deriveKey(null, KEY_PURPOSES.CSRF_TOKEN), /non-empty secret/);
assert.throws(() => deriveKey(Buffer.from(SECRET), KEY_PURPOSES.CSRF_TOKEN), /non-empty secret/);
assert.throws(() => deriveKey(SECRET, 'not-a-declared-purpose'), /Unknown key derivation purpose/);
assert.throws(() => deriveKey(SECRET, ''), /Unknown key derivation purpose/);
assert.throws(() => deriveKey(SECRET, KEY_PURPOSES.CSRF_TOKEN, 8), /between 16 and 64 bytes/);
assert.throws(() => deriveKey(SECRET, KEY_PURPOSES.CSRF_TOKEN, 65), /between 16 and 64 bytes/);
assert.throws(() => deriveKey(SECRET, KEY_PURPOSES.CSRF_TOKEN, 32.5), /between 16 and 64 bytes/);

/*
 * The server must not reintroduce a shared key: that the composition root
 * makes no keyed construction of its own -- every key is one of these,
 * derived for its purpose -- is test/composition-root.test.js's, over the
 * root's syntax tree.
 *
 * SESSION_SECRET reaches the snapshot signing config unchanged on purpose: that
 * value is compared against the operator's snapshot secret to reject reuse, so
 * deriving it there would defeat the check it exists to perform. That the
 * composed production server refuses a snapshot secret that is its session
 * secret is test/composition.test.js's.
 */

console.log('key derivation tests passed');
