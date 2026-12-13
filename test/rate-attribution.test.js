'use strict';

/*
 * Who an API request is counted as (ADR-105), with the session store
 * scripted: the tag that tells an issued account value from any other without
 * a read, the one read per request the rate limit and the route's guard share,
 * and what the composition hands the admission step for each kind of request
 * -- all of it keyed digests, never an address, a value or a principal.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { KEY_PURPOSES, deriveKey } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const { accountSessionLineage, accountSessionLookup, accountSessionValueIssued } = require('../apps/api/src/modules/identity-access/index.ts');
const { newAccountSessionLineage, newAccountSessionValue, accountSessionHash, ACCOUNT_SESSION_VALUE } = require('../apps/api/src/modules/identity-access/domain/account-binding.ts');
const { createRequestAttribution, SIGN_IN_BODY_BYTES } = require('../apps/api/src/composition/rate-attribution.ts');
const { rateLimitIdentity, rateLimitKey } = require('../apps/api/src/platform/rate-limit/rate-limit-identity.ts');
const { LOCAL_ADMISSION_CEILING, NETWORK_LOCAL_CEILING } = require('../apps/api/src/http/pipeline/index.ts');

process.exitCode = 1;
const SECRET = 'rate-attribution-test-secret-0123456789abcdef';
const tagKey = deriveKey(SECRET, KEY_PURPOSES.ACCOUNT_SESSION_VALUE_TAG);
const otherKey = deriveKey(`${SECRET}-other`, KEY_PURPOSES.ACCOUNT_SESSION_VALUE_TAG);
const hmacKey = deriveKey(SECRET, KEY_PURPOSES.RATE_LIMIT_IDENTITY);

/* ---- The tag --------------------------------------------------------------------------------------- */
{
  const lineage = newAccountSessionLineage();
  const issued = newAccountSessionValue(lineage, tagKey);
  assert.match(issued, ACCOUNT_SESSION_VALUE, 'a tagged value reads as every value always has');
  assert.equal(accountSessionLineage(issued), lineage);
  assert.match(accountSessionHash(issued), /^[0-9a-f]{64}$/, 'and the database keeps its digest as before');
  assert.equal(accountSessionValueIssued(issued, tagKey), true);
  assert.notEqual(newAccountSessionValue(lineage, tagKey), issued, 'every value of a lineage is a new one');
  assert.equal(accountSessionValueIssued(issued, otherKey), false, 'a value of another key is not this server\'s');
  assert.equal(accountSessionValueIssued(newAccountSessionValue(lineage), tagKey), false, 'an untagged value -- invented, or issued before tags -- is not');
  assert.equal(accountSessionValueIssued(`${newAccountSessionLineage()}${issued.slice(64)}`, tagKey), false, 'the tag binds the lineage');
  assert.equal(accountSessionValueIssued(issued.slice(65), tagKey), false, 'a value without lineage is not');
  const flipped = `${issued.slice(0, 70)}${issued[70] === 'A' ? 'B' : 'A'}${issued.slice(71)}`;
  assert.equal(accountSessionValueIssued(flipped, tagKey), false, 'nor one altered anywhere');
  /* base64url's last character carries spare bits: a second spelling of the same bytes is not a value the server wrote. */
  const last = issued.at(-1);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const sibling = alphabet[(alphabet.indexOf(last) & ~3) | ((alphabet.indexOf(last) + 1) & 3)];
  const respelled = `${issued.slice(0, -1)}${sibling}`;
  assert.deepEqual(Buffer.from(respelled.slice(65), 'base64url'), Buffer.from(issued.slice(65), 'base64url'), 'the respelling decodes to the same bytes');
  assert.equal(accountSessionValueIssued(respelled, tagKey), false, 'and is refused');
  for (const nothing of [null, undefined, 42, '', 'x'.repeat(108)]) assert.equal(accountSessionValueIssued(nothing, tagKey), false);
  assert.throws(() => accountSessionValueIssued(issued, Buffer.alloc(8)), /derived key/);
  assert.throws(() => newAccountSessionValue(lineage, Buffer.alloc(8)), /derived key/);
}

(async () => {
  /* ---- One read per request ------------------------------------------------------------------------- */
  {
    const asked = [];
    const lookup = accountSessionLookup({ session: async value => { asked.push(value); return { principalId: 'p', verified: true }; } });
    const one = {}; const two = {};
    assert.equal(await lookup(one, 'a'), await lookup(one, 'a'));
    await lookup(two, 'a');
    await lookup(one, 'b');
    assert.deepEqual(asked, ['a', 'a', 'b'], 'the same request and value ask once; another request or value asks again');
    const failing = accountSessionLookup({ session: async () => { throw new Error('down'); } });
    const req = {};
    await assert.rejects(failing(req, 'a'), /down/);
    await assert.rejects(failing(req, 'a'), /down/, 'a failed read is the same failure to the guard, never a quiet null');
  }

  /* ---- What each request is counted as ------------------------------------------------------------- */
  const PRINCIPAL = '33333333-3333-4333-8333-333333333333';
  const lineage = newAccountSessionLineage();
  const live = newAccountSessionValue(lineage, tagKey);
  const replaced = newAccountSessionValue(lineage, tagKey);
  const waiting = newAccountSessionValue(newAccountSessionLineage(), tagKey);
  const invented = newAccountSessionValue(newAccountSessionLineage());
  const reads = [];
  let now = 1_000_000;
  const answers = new Map([
    [live, { principalId: PRINCIPAL, workspaceId: 'w', providerSession: 'sess_x', verified: true, expiresAt: '', verifiedUntil: '' }],
    [replaced, { superseded: true }],
    [waiting, { principalId: PRINCIPAL, workspaceId: 'w', providerSession: 'sess_y', verified: false, expiresAt: '', verifiedUntil: '' }]
  ]);
  const accounts = {
    cookieName: () => 'nv_account', issued: value => accountSessionValueIssued(value, tagKey), lineageOf: accountSessionLineage,
    sessionFor: async (req, value) => { reads.push(value); return answers.get(value) ?? null; }
  };
  const legacySession = { sid: 'l'.repeat(48) };
  const attributionOf = withAccounts => createRequestAttribution({
    hmacKey, readCookie: (req, name) => (req.cookies || {})[name] ?? null, unseal: value => (value === 'sealed' ? legacySession : null),
    accounts: withAccounts ? accounts : null, now: () => now
  });
  const withAccounts = attributionOf(true);
  const withoutAccounts = attributionOf(false);
  const request = ({ ip = '198.51.100.4', method = 'GET', baseUrl = '/api', path = '/version', cookies = {}, length } = {}) => ({
    ip, method, baseUrl, path, cookies, headers: length === undefined ? {} : { 'content-length': String(length) }
  });
  const key = (kind, parts) => rateLimitKey({ kind, parts, hmacKey, namespace: 'api' });
  const network = key('network', ['198.51.100.4']);
  const address = rateLimitIdentity({ address: '198.51.100.4', hmacKey, namespace: 'api' }).key;
  const ceilings = claim => claim.bounds.map(bound => bound.ceiling);
  const noRawIdentity = claim => {
    const text = JSON.stringify({ ...claim, identity: undefined });
    for (const raw of ['198.51.100.4', live, replaced, invented, PRINCIPAL, lineage, legacySession.sid]) assert(!text.includes(raw), `${raw.slice(0, 12)} is not in the claim`);
  };

  /* Anonymous: its network, bounded as the network's anonymous traffic. */
  const anonymous = withAccounts.classify(request());
  assert.equal(anonymous.network, network);
  assert.deepEqual(anonymous.bounds, [{ key: `${network}#anonymous`, ceiling: LOCAL_ADMISSION_CEILING }], 'bounded apart from the network\'s credentialed traffic');
  assert.equal(await anonymous.identity(), address);
  noRawIdentity(anonymous);

  /* An invented value is not looked up at all, and is its network. */
  const forged = withAccounts.classify(request({ cookies: { nv_account: invented } }));
  assert.equal(await forged.identity(), address);
  assert.deepEqual(reads, [], 'a value the server did not issue costs no read');

  /* An issued, live, confirmed value is its principal: credentialed traffic, its own local bound, one read. */
  const signedIn = withAccounts.classify(request({ cookies: { nv_account: live } }));
  assert.deepEqual(ceilings(signedIn), [NETWORK_LOCAL_CEILING, LOCAL_ADMISSION_CEILING]);
  assert.equal(signedIn.bounds[0].key, `${network}#credentialed`);
  assert.equal(await signedIn.identity(), key('principal', [PRINCIPAL]));
  assert.deepEqual(reads, [live]);
  assert.deepEqual(signedIn.remember, [signedIn.bounds[1].key], 'a refusal of the principal is remembered under the value too');
  noRawIdentity(signedIn);
  /* From another network, the same principal. */
  assert.equal(await withAccounts.classify(request({ ip: '2001:db8::9', cookies: { nv_account: live } })).identity(), key('principal', [PRINCIPAL]));

  /* A replaced value, or one waiting for confirmation, is its network -- and is not read again while the window lasts. */
  for (const value of [replaced, waiting]) {
    reads.length = 0;
    assert.equal(await withAccounts.classify(request({ cookies: { nv_account: value } })).identity(), address);
    assert.equal(await withAccounts.classify(request({ cookies: { nv_account: value } })).identity(), address);
    assert.deepEqual(reads, [value], 'a value found to open nothing is remembered as such');
  }
  now += 60_001;
  reads.length = 0;
  await withAccounts.classify(request({ cookies: { nv_account: replaced } })).identity();
  assert.deepEqual(reads, [replaced], 'and read again once the window passed');
  /* A failed read is not remembered as opening nothing: it fails the request. */
  const failing = createRequestAttribution({
    hmacKey, readCookie: (req, name) => (req.cookies || {})[name] ?? null, unseal: () => null,
    accounts: { ...accounts, sessionFor: async () => { throw new Error('down'); } }
  });
  await assert.rejects(failing.classify(request({ cookies: { nv_account: live } })).identity(), /down/);

  /* A sign-in: counted by its route as the subject its token names; until then only local bounds, asked of nobody. */
  const signingIn = withAccounts.classify(request({ method: 'POST', path: '/account/session', length: 900 }));
  assert.equal(signingIn.identity, undefined);
  assert.deepEqual(signingIn.bounds, [{ key: `${network}#signing-in`, ceiling: NETWORK_LOCAL_CEILING }]);
  const confirming = withAccounts.classify(request({ method: 'POST', path: '/account/session', length: 900, cookies: { nv_account: live } }));
  assert.equal(confirming.identity, undefined);
  assert.deepEqual(ceilings(confirming), [NETWORK_LOCAL_CEILING, LOCAL_ADMISSION_CEILING]);
  assert.notEqual(confirming.bounds[1].key, signedIn.bounds[1].key, 'a confirmation is bounded apart from its value\'s other requests');
  assert.equal(withAccounts.subjectKey({ authority: 'https://a.clerk.accounts.dev', subject: 'user_x' }), key('subject', ['clerk', 'https://a.clerk.accounts.dev', 'user_x']));
  assert.notEqual(withAccounts.subjectKey({ authority: 'https://b.clerk.accounts.dev', subject: 'user_x' }), withAccounts.subjectKey({ authority: 'https://a.clerk.accounts.dev', subject: 'user_x' }));
  /* One that declares a body larger than a token, or none, is not taken as a sign-in: it is counted on arrival, as its network. */
  for (const length of [SIGN_IN_BODY_BYTES + 1, undefined]) {
    const oversized = withAccounts.classify(request({ method: 'POST', path: '/account/session', length }));
    assert.equal(await oversized.identity(), address);
  }
  /* Every spelling the router answers as the sign-in route is that route -- any letter case, one trailing slash -- and nothing else is. */
  for (const [baseUrl, path] of [['/api', '/account/session/'], ['/API', '/Account/SESSION'], ['/Api', '/ACCOUNT/session/']]) {
    assert.equal(withAccounts.classify(request({ method: 'POST', baseUrl, path, length: 900 })).identity, undefined, `${baseUrl}${path} is the sign-in route`);
    assert.equal(await withAccounts.classify(request({ method: 'DELETE', baseUrl, path, cookies: { nv_account: replaced } })).identity(), key('lineage', [lineage]),
      `${baseUrl}${path} is the sign-out route`);
  }
  for (const path of ['/account/session//', '/account/sessions', '/account/session/x', '/account/session.json', '/account/%73ession', '/account/session%2F']) {
    assert.equal(await withAccounts.classify(request({ method: 'POST', path, length: 900 })).identity(), address, `${path} is not the sign-in route`);
  }

  /* A sign-out with an issued value: the logical session it ends, without a read. */
  reads.length = 0;
  const signingOut = withAccounts.classify(request({ method: 'DELETE', path: '/account/session', cookies: { nv_account: replaced } }));
  assert.equal(await signingOut.identity(), key('lineage', [lineage]));
  assert.deepEqual(reads, []);
  assert.equal(await withAccounts.classify(request({ method: 'DELETE', path: '/account/session', cookies: { nv_account: invented } })).identity(), address);

  /* Where accounts sign in, GitHub's cookie opens nothing and counts for nothing; where GitHub signs people in, a sealed session is itself. */
  assert.equal(await withAccounts.classify(request({ cookies: { nv_session: 'sealed' } })).identity(), address);
  const github = withoutAccounts.classify(request({ cookies: { nv_session: 'sealed' } }));
  const own = rateLimitIdentity({ session: legacySession, address: '198.51.100.4', hmacKey, namespace: 'api' }).key;
  assert.equal(await github.identity(), own);
  assert.deepEqual(github.bounds, [{ key: `${network}#credentialed`, ceiling: NETWORK_LOCAL_CEILING }, { key: own, ceiling: LOCAL_ADMISSION_CEILING }]);
  assert.equal(await withoutAccounts.classify(request({ cookies: { nv_session: 'forged' } })).identity(), address);
  assert.equal(await withoutAccounts.classify(request({ cookies: { nv_account: live } })).identity(), address, 'an account value where accounts do not sign in is nothing');

  /* A request with no address shares one bucket and one network with every other such request. */
  const nowhere = withAccounts.classify(request({ ip: null }));
  assert.equal(nowhere.network, key('network', ['unattributed']));
  assert.equal(await nowhere.identity(), rateLimitIdentity({ address: undefined, hmacKey, namespace: 'api' }).key);
  assert.equal(withAccounts.classify(request({ ip: 'not-an-address' })).network, nowhere.network);

  console.log('rate attribution: ok');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exitCode = 1; });
