'use strict';
/*
 * How many webhook deliveries one sender may make, and all the senders of one
 * network (apps/api/src/modules/pulsar/application/webhook-limiter.ts), with
 * the shared counter scripted: what it is asked and never told, what is
 * answered from memory instead of asking it, and how much memory that takes.
 * What the delivery route does with the answer is
 * test/native-assets-bridge.test.js's; the whole through a real server and its
 * database is test/rate-admission-server.test.js's.
 */
const assert = require('node:assert/strict');
const {
  WEBHOOK_NETWORK_LIMIT, WEBHOOK_RATE_LIMIT, WEBHOOK_RATE_WINDOW_MS, createWebhookLimiter
} = require('../apps/api/src/modules/pulsar/index.ts');
const { KEY_PURPOSES, deriveKey } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const hmacKey = deriveKey('webhook-limiter-test-secret-0123456789abcdef', KEY_PURPOSES.RATE_LIMIT_IDENTITY);

const admitted = { allowed: true, refusedBy: null, retryAfterMs: 0 };
const always = { countAdmission: async () => admitted };

process.exitCode = 1;
(async () => {
  assert.deepEqual([WEBHOOK_RATE_LIMIT, WEBHOOK_RATE_WINDOW_MS, WEBHOOK_NETWORK_LIMIT], [120, 60000, 1200]);
  let clock = 1_000_000;
  const now = () => clock;

  /* ---- What the counter is asked, and what its answer does ---- */
  const answers = [];
  const counted = [];
  const store = { async countAdmission(request) { counted.push(request); const answer = answers.shift(); if (answer instanceof Error) throw answer; return answer; } };
  let shared = store;
  const limiter = createWebhookLimiter({ counter: () => shared, hmacKey, now });
  const allow = (ip, hook = 'h1') => limiter.allowWebhookRequest({ ip }, hook);

  /* The sender and its network, in one question, under keyed digests that are not the address. */
  answers.push(admitted);
  assert.equal(await allow('203.0.113.77', 'h9'), true);
  const asked = counted.at(-1);
  assert.deepEqual({ ...asked, key: undefined, aggregateKey: undefined },
    { namespace: 'webhook', key: undefined, aggregateKey: undefined, windowMs: 60000, limit: 120, aggregateLimit: 1200, inclusiveReset: true });
  assert.match(asked.key, /^webhook:address:[A-Za-z0-9_-]{32}$/);
  assert.match(asked.aggregateKey, /^webhook:network:[A-Za-z0-9_-]{32}$/);
  assert(!JSON.stringify(asked).includes('203.0.113.77'), 'the counter is never told the address');
  answers.push(admitted);
  await allow('::ffff:203.0.113.77', 'h9');
  assert.deepEqual(counted.at(-1), asked, 'a sender is one sender however its socket spelled the address');
  answers.push(admitted);
  await allow('203.0.113.77', 'h10');
  assert.notEqual(counted.at(-1).key, asked.key, 'a sender is counted per hook');
  assert.equal(counted.at(-1).aggregateKey, asked.aggregateKey, 'and its network across them');
  answers.push(admitted);
  await allow(undefined, 'h9');
  assert.notEqual(counted.at(-1).key, asked.key, 'an unknown sender is nobody else');

  /* A sender refused: held for the rest of the window without asking again, and lifted with it. */
  answers.push({ allowed: false, refusedBy: 'identity', retryAfterMs: 20000 });
  assert.equal(await allow('3.3.3.3'), false, 'the shared counter refuses');
  const askedBefore = counted.length;
  answers.push(admitted);
  assert.equal(await allow('3.3.3.3'), false);
  assert.equal(counted.length, askedBefore, 'a refusal holds without another question');
  clock += 20000;
  assert.equal(await allow('3.3.3.3'), true, 'and lifts with the window the counter named');

  /* A counter that cannot answer, or is not there, is not permission; nor is that remembered as a refusal. */
  answers.push(new Error('counter down'));
  assert.equal(await allow('4.4.4.4'), false);
  shared = null;
  assert.equal(await allow('4.4.4.4'), false, 'nothing is ever counted only in this process instead');
  shared = store;
  answers.push(admitted);
  assert.equal(await allow('4.4.4.4'), true);

  /* A network refused: its other senders are refused without a question; other networks are asked. */
  answers.push({ allowed: false, refusedBy: 'aggregate', retryAfterMs: 15000 });
  assert.equal(await allow('2001:db8:7:7::1'), false);
  const askedAtNetwork = counted.length;
  answers.push(admitted);
  assert.equal(await allow('2001:db8:7:7::2'), false, 'another address of the refused /64');
  assert.equal(counted.length, askedAtNetwork);
  assert.equal(await allow('2001:db8:7:8::1'), true, 'another /64 is asked about');

  /* Past the limit and thirty more, this process refuses without asking, whatever the counter would say, until the window closes. */
  for (let i = 0; i < 151; i += 1) answers.push(admitted);
  for (let i = 0; i < 150; i += 1) assert.equal(await allow('5.5.5.5'), true, `delivery ${i + 1}`);
  const before = counted.length;
  assert.equal(await allow('5.5.5.5'), false);
  clock += WEBHOOK_RATE_WINDOW_MS - 1;
  assert.equal(await allow('5.5.5.5'), false, 'the window has not passed');
  assert.equal(counted.length, before, 'the 151st is refused before the counter');
  clock += 1;
  assert.equal(await allow('5.5.5.5'), true, 'it reopens once sixty seconds have passed');

  /* ---- The memory it takes: past 2,000 senders, those two windows old go, and only those ---- */
  const sender = i => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
  const sweep = createWebhookLimiter({ counter: () => always, hmacKey, now });
  for (let i = 0; i < 2000; i += 1) await sweep.allowWebhookRequest({ ip: sender(i) }, 'h');
  assert.equal(sweep.tracked(), 2000);
  clock += 2 * WEBHOOK_RATE_WINDOW_MS - 1;
  await sweep.allowWebhookRequest({ ip: '192.0.2.2' }, 'h');
  assert.equal(sweep.tracked(), 2001, 'nothing is two windows old yet');
  clock += 1;
  await sweep.allowWebhookRequest({ ip: '192.0.2.3' }, 'h');
  assert.equal(sweep.tracked(), 2, 'the old ones are swept; the fresh ones stay');
  /* A sender past its limit stays refused through a crowd of fresh ones: the sweep takes only what is old. */
  const fresh = createWebhookLimiter({ counter: () => always, hmacKey, now });
  for (let i = 0; i < 151; i += 1) await fresh.allowWebhookRequest({ ip: '192.0.2.1' }, 'h');
  for (let i = 0; i < 2000; i += 1) await fresh.allowWebhookRequest({ ip: sender(100000 + i) }, 'h');
  assert.equal(await fresh.allowWebhookRequest({ ip: '192.0.2.1' }, 'h'), false);
  /* However many fresh senders arrive within a window, the buckets kept are bounded: past twenty thousand the oldest go. */
  const crowded = createWebhookLimiter({ counter: () => always, hmacKey, now });
  for (let i = 0; i < 25000; i += 1) await crowded.allowWebhookRequest({ ip: sender(200000 + i) }, 'h');
  assert(crowded.tracked() <= 20000, `${crowded.tracked()} buckets kept`);
  assert.equal(await createWebhookLimiter({ counter: () => always, hmacKey }).allowWebhookRequest({ ip: '192.0.2.9' }, 'h'), true, 'the real clock by default');

  console.log('webhook limiter tests passed');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exitCode = 1; });
