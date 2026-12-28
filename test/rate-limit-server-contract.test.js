'use strict';

const assert = require('assert');

const LIMIT = 300;

/*
 * The shared counter is what makes a limit mean the same on every instance,
 * but consulting it is a query -- and a limiter that queries once per request
 * lets an attacker turn a flood of cheap HTTP into a flood of database work
 * against a pool of three connections.
 *
 * The local buckets in front of it are what prevent that, and only if they
 * are consulted first. Once the shared counter has refused a caller, or a
 * network, this process must answer from memory until the window closes, so
 * the caller sending the most requests is the one costing no queries at all.
 * That ordering is the design (ADR-105). A request sent to a server cannot see
 * it, so the step is driven here with a counter that records every question.
 */
async function admissionProperties() {
  const {
    apiRateAdmission, admitDeferred, API_RATE_LIMIT, API_RATE_WINDOW_MS, LOCAL_ADMISSION_CEILING, NETWORK_RATE_LIMIT, NETWORK_LOCAL_CEILING
  } = require('../apps/api/src/http/pipeline/index.ts');
  assert.deepStrictEqual([API_RATE_LIMIT, NETWORK_RATE_LIMIT, LOCAL_ADMISSION_CEILING, NETWORK_LOCAL_CEILING], [LIMIT, 10 * LIMIT, LIMIT + 30, 11 * LIMIT]);
  let now = 1_000_000;
  const admitted = { allowed: true, refusedBy: null, retryAfterMs: 0 };
  let answer = () => Promise.resolve(admitted);
  const asked = [];
  const counter = { countAdmission(request) { asked.push(request); return answer(request); } };
  let shared = counter;
  /*
   * A request names its caller and its network, and presents a credential bounded and remembered under its own key, as the
   * composition's are; a caller ending in '?' is one whose validation fails. Each validation is recorded: it stands for the
   * read a session costs.
   */
  const validated = [];
  const claimOf = req => {
    if (req.caller === '!') throw new Error('unclassifiable');
    return {
      network: `net:${req.network || 'n1'}`,
      bounds: [{ key: `credential:${req.caller}`, ceiling: LOCAL_ADMISSION_CEILING }],
      identity: req.deferred ? undefined : (req.caller.endsWith('?') ? () => Promise.reject(new Error('lookup failed')) : () => { validated.push(req.caller); return `id:${req.caller}`; }),
      remember: [`credential:${req.caller}`]
    };
  };
  const step = apiRateAdmission({ classify: claimOf, counter: () => shared, now: () => now });
  const responder = resolve => ({
    code: 200, headers: {}, headersSent: false,
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
    status(code) { this.code = code; return this; },
    json(body) { this.headersSent = true; resolve({ status: this.code, body, retryAfter: this.headers['retry-after'] }); return this; }
  });
  const admit = (caller, extra = {}) => new Promise(resolve => {
    const req = { caller, ...extra };
    step(req, responder(resolve), () => resolve({ status: 'next', req }));
  });

  /* Within the limit the shared counter decides, the caller and its network in one question, on the API's own window. */
  assert.deepStrictEqual(await admit('a'), { status: 'next', req: { caller: 'a' } });
  assert.deepStrictEqual(asked, [{
    namespace: 'api', key: 'id:a', aggregateKey: 'net:n1', windowMs: API_RATE_WINDOW_MS, limit: LIMIT, aggregateLimit: NETWORK_RATE_LIMIT, inclusiveReset: false
  }], 'the API window keeps its own boundary rather than adopting the webhook one');

  /* Refused once as itself, the caller -- and the credential that led to it -- is refused from memory while the window lasts. */
  answer = () => Promise.resolve({ allowed: false, refusedBy: 'identity', retryAfterMs: 30000 });
  const refused = await admit('b');
  assert.deepStrictEqual([refused.status, refused.body, refused.retryAfter], [429, { error: 'Rate limit: slow down a little' }, '30']);
  const askedBefore = asked.length;
  const validatedBefore = validated.length;
  for (let i = 0; i < 50; i += 1) assert.strictEqual((await admit('b')).status, 429);
  assert.strictEqual(asked.length, askedBefore,
    'an already-refused caller must be answered from memory before the shared counter is asked, or a throttled flood becomes a query per request');
  assert.strictEqual(validated.length, validatedBefore, 'nor is its credential validated again: the refusal is remembered under it, before any read');
  /* Another caller on the same network is still asked about. */
  answer = () => Promise.resolve(admitted);
  assert.strictEqual((await admit('c')).status, 'next');
  assert.strictEqual(asked.length, askedBefore + 1);
  /* Once the window the counter named has closed, the refused caller is asked about again. */
  now += 30001;
  assert.strictEqual((await admit('b')).status, 'next');
  assert.strictEqual(asked.length, askedBefore + 2);

  /* Refused as its network: every caller of that network is refused from memory, and callers of other networks are not. */
  answer = () => Promise.resolve({ allowed: false, refusedBy: 'aggregate', retryAfterMs: 10000 });
  assert.strictEqual((await admit('g', { network: 'busy' })).status, 429);
  const askedAtNetwork = asked.length;
  answer = () => Promise.resolve(admitted);
  assert.strictEqual((await admit('h', { network: 'busy' })).status, 429, 'another caller of a refused network is refused without a question');
  assert.strictEqual(asked.length, askedAtNetwork);
  assert.strictEqual((await admit('g', { network: 'quiet' })).status, 'next', 'the caller itself, on another network, is asked about');
  assert.strictEqual(asked.length, askedAtNetwork + 1);
  now += 10001;
  assert.strictEqual((await admit('h', { network: 'busy' })).status, 'next', 'and the network is asked about once its window closed');

  /* A counter that cannot answer has not said the caller is within their limit; nor is the failure remembered as a refusal. */
  answer = () => Promise.reject(new Error('connection refused'));
  const unavailable = await admit('d');
  assert.deepStrictEqual([unavailable.status, unavailable.body.code], [503, 'RATE_LIMIT_UNAVAILABLE'],
    'a shared-counter failure must be reported as unavailable rather than permitting the request');
  answer = () => Promise.resolve(admitted);
  assert.strictEqual((await admit('d')).status, 'next');
  /* Nor can a request whose caller cannot be validated, or classified, be admitted. */
  assert.deepStrictEqual([(await admit('v?')).status, (await admit('!')).status], [503, 503]);
  /* A missing counter refuses: nothing is ever counted only here instead. */
  shared = null;
  assert.strictEqual((await admit('w')).body.code, 'RATE_LIMIT_UNAVAILABLE', 'no silent fallback to a per-process limit');
  shared = counter;

  /* The local ceiling is the backstop for a shared counter that never refuses. */
  now += API_RATE_WINDOW_MS + 1;
  const askedAtStart = asked.length;
  let firstRefusal = null;
  for (let sent = 1; sent <= LOCAL_ADMISSION_CEILING + 5 && firstRefusal === null; sent += 1) {
    if ((await admit('e')).status === 429) firstRefusal = sent;
  }
  assert.strictEqual(firstRefusal, LOCAL_ADMISSION_CEILING + 1);
  assert.strictEqual(asked.length - askedAtStart, LOCAL_ADMISSION_CEILING, 'the request over the ceiling is refused without a query');

  /* A request its route takes the turn of is passed on unasked, then counted as the caller the route names. */
  now += API_RATE_WINDOW_MS + 1;
  const askedAtDeferral = asked.length;
  const deferred = await admit('s', { deferred: true });
  assert.strictEqual(deferred.status, 'next');
  assert.strictEqual(asked.length, askedAtDeferral, 'nothing is asked before the route knows who is asking');
  const routed = await new Promise(resolve => { const res = responder(resolve); admitDeferred(deferred.req, res, 'id:subject').then(ok => { if (ok) resolve({ status: 'next' }); }); });
  assert.strictEqual(routed.status, 'next');
  assert.deepStrictEqual([asked.length, asked.at(-1).key, asked.at(-1).aggregateKey], [askedAtDeferral + 1, 'id:subject', 'net:n1']);
  answer = () => Promise.resolve({ allowed: false, refusedBy: 'identity', retryAfterMs: 5000 });
  const again = await admit('s', { deferred: true });
  const deferredRefusal = await new Promise(resolve => { const res = responder(resolve); admitDeferred(again.req, res, 'id:subject'); });
  assert.deepStrictEqual([deferredRefusal.status, deferredRefusal.retryAfter], [429, '5']);
  answer = () => Promise.resolve(admitted);
  const turnOn = (req, identity) => new Promise(resolve => { const res = responder(resolve); admitDeferred(req, res, identity).then(ok => { if (ok) resolve({ status: 'next' }); }); });
  /*
   * A request the step counted when it arrived -- its spelling or framing taken for another caller's -- is counted again, as
   * the caller its route names: no spelling of a request escapes the route's count.
   */
  const counted = await admit('t');
  const askedAtSecondTurn = asked.length;
  assert.strictEqual((await turnOn(counted.req, 'id:respelled')).status, 'next');
  assert.deepStrictEqual([asked.length, asked.at(-1).key, asked.at(-1).aggregateKey], [askedAtSecondTurn + 1, 'id:respelled', 'net:n1']);
  /* Refused there, that caller is refused, not the credential the request presented: its own requests are still asked about. */
  const presenting = await admit('u');
  answer = () => Promise.resolve({ allowed: false, refusedBy: 'identity', retryAfterMs: 5000 });
  assert.deepStrictEqual((await turnOn(presenting.req, 'id:named')).status, 429);
  answer = () => Promise.resolve(admitted);
  const askedAfterNamedRefusal = asked.length;
  assert.strictEqual((await admit('u')).status, 'next');
  assert.strictEqual(asked.length, askedAfterNamedRefusal + 1, 'the credential is asked about, not refused from memory');
  assert.strictEqual((await turnOn((await admit('s', { deferred: true })).req, 'id:named')).status, 429, 'while the caller the route named stays refused');
  /* A turn is taken once, and a request the step never let through has nothing to say it may be admitted: neither is admitted. */
  const askedAtMissing = asked.length;
  for (const req of [counted.req, presenting.req, { caller: 'never admitted' }]) {
    const missing = await turnOn(req, 'id:subject');
    assert.deepStrictEqual([missing.status, missing.body.code], [503, 'RATE_LIMIT_UNAVAILABLE'], 'a missing turn refuses rather than admitting');
  }
  assert.strictEqual(asked.length, askedAtMissing, 'and asks nothing');
  const answeredAlready = { headersSent: true, setHeader() { throw new Error('answered'); }, status() { throw new Error('answered'); }, json() { throw new Error('answered'); } };
  assert.strictEqual(await admitDeferred({ caller: 'answered' }, answeredAlready, 'id:subject'), false, 'refused without writing to a response already begun');

  /* The webhook window keeps its own rule, reopening once sixty seconds have passed: test/webhook-limiter.test.js's. */
}

admissionProperties().then(() => console.log('rate-limit-server-contract: ok')).catch(error => { console.error(error); process.exitCode = 1; });
