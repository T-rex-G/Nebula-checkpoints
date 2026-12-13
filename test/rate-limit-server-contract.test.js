'use strict';
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { withLifetime } = require('./fixtures/local-session');

/*
 * The API rate limiter keyed its buckets on the raw session cookie:
 *
 *   const key = (getCookie(req, 'nv_session') || req.ip || '').slice(0, 40);
 *
 * These are the two properties that line did not hold. A caller must not be
 * able to mint bucket identities by varying a cookie it controls, and a
 * session whose cookie is re-sealed must keep the counter it had.
 */

const assert = require('assert');
const crypto = require('crypto');
const path = require('path');
const { spawn } = require('child_process');
const { KEY_PURPOSES, deriveKey } = require('../apps/api/src/platform/crypto/key-derivation.ts');

const root = path.resolve(__dirname, '..');
const port = freePort();
const secret = 'rate-limit-server-test-secret-0123456789abcdef-0123456789abcdef';
const key = deriveKey(secret, KEY_PURPOSES.SESSION_CONTENT);
const LIMIT = 300;

function seal(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(withLifetime(value)), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64url');
}

function session(sessionNonce, login = 'rate-fixture-user') {
  return {
    accounts: [{ provider: 'github', authMethod: 'token', login, token: 'fixture-token' }],
    active: 0,
    security: { sessionNonce, stepUp: null }
  };
}

const child = spawn(process.execPath, [serverEntry()], {
  cwd: root,
  env: {
    ...process.env,
    PORT: String(port),
    NODE_ENV: 'test',
    SESSION_SECRET: secret,
    DATABASE_URL: '',
    NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn'
  },
  stdio: ['ignore', 'pipe', 'pipe']
});
let logs = '';
child.stdout.on('data', chunk => { logs += chunk.toString(); });
child.stderr.on('data', chunk => { logs += chunk.toString(); });

/* CSRF issuance exercises authenticated rate limits without an upstream request. */
async function call(cookie) {
  const headers = cookie ? { cookie } : {};
  const response = await fetch(`http://127.0.0.1:${port}/api/security/csrf`, { headers });
  if (response.body) await response.body.cancel();
  return response.status;
}

async function waitForServer() {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Server exited early\n${logs}`);
    try {
      const response = await fetch(`http://127.0.0.1:${port}/healthz`);
      if (response.body) await response.body.cancel();
      if (response.ok) return;
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Server did not become ready\n${logs}`);
}

/* Spends one bucket to its ceiling and reports where the 429 first appeared. */
async function exhaust(cookieFor) {
  for (let sent = 1; sent <= LIMIT + 1; sent += 1) {
    const status = await cookieFor(sent);
    if (status === 429) return sent;
  }
  return null;
}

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
 * That ordering is the design (ADR-105). No behavioural test against a server
 * without a database can see it, so the step is driven here with a counter
 * that records every question.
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
  const step = apiRateAdmission({ classify: claimOf, counter: () => shared, distributed: true, now: () => now });
  const localOnly = apiRateAdmission({ classify: claimOf, counter: () => null, distributed: false, now: () => now });
  const responder = resolve => ({
    code: 200, headers: {}, headersSent: false,
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
    status(code) { this.code = code; return this; },
    json(body) { this.headersSent = true; resolve({ status: this.code, body, retryAfter: this.headers['retry-after'] }); return this; }
  });
  const admitWith = (handler, caller, extra = {}) => new Promise(resolve => {
    const req = { caller, ...extra };
    handler(req, responder(resolve), () => resolve({ status: 'next', req }));
  });
  const admit = (caller, extra) => admitWith(step, caller, extra);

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
  /* Where the deployment counts in a shared counter, a missing one refuses: nothing is ever counted only here instead. */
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

  /* Without a database this process is the only counter, and its own buckets are the limit: the caller's, then the network's. */
  now += API_RATE_WINDOW_MS + 1;
  let localRefusal = null;
  for (let sent = 1; sent <= LIMIT + 5 && localRefusal === null; sent += 1) {
    if ((await admitWith(localOnly, 'f')).status === 429) localRefusal = sent;
  }
  assert.strictEqual(localRefusal, LIMIT + 1);
  now += API_RATE_WINDOW_MS + 1;
  let networkRefusal = null;
  for (let sent = 1; sent <= NETWORK_RATE_LIMIT + 5 && networkRefusal === null; sent += 1) {
    if ((await admitWith(localOnly, `many-${sent % 20}`, { network: 'nat' })).status === 429) networkRefusal = sent;
  }
  assert.strictEqual(networkRefusal, NETWORK_RATE_LIMIT + 1, 'twenty callers of one network share its three thousand');
  /* The webhook window keeps its own rule, reopening once sixty seconds have passed: test/pulsar-webhook-intake.test.js's. */
}

(async () => {
  await admissionProperties();
  await waitForServer();

  /* A forged cookie is not a session, so it must not buy its own bucket. */
  const forgedFirst429 = await exhaust(sent => call(`nv_session=forged-${sent}-${'x'.repeat(64)}`));
  assert.strictEqual(
    forgedFirst429, LIMIT + 1,
    `rotating an unsealable cookie must share one bucket: expected a 429 on request ${LIMIT + 1}, got ${forgedFirst429 === null ? 'none in ' + (LIMIT + 1) + ' requests' : 'one on ' + forgedFirst429}`
  );

  /* That bucket is the address, so a second forged shape is already spent. */
  assert.strictEqual(
    await call(`nv_session=${'z'.repeat(80)}`), 429,
    'an unsealable cookie must be counted against the caller address, not its own key'
  );

  /*
   * A sealed session re-issued mid-window keeps its counter. seal() draws a
   * fresh IV and authentication tag every call, so identity has to come from
   * the payload, not the ciphertext.
   */
  const nonce = 'a'.repeat(48);
  let spent = 0;
  for (let i = 0; i < 12; i += 1) {
    const status = await call(`nv_session=${seal(session(nonce))}`);
    assert.strictEqual(status !== 429, true, `a fresh session must not be limited after ${i} requests`);
    spent += 1;
  }
  const resealedFirst429 = await exhaust(() => call(`nv_session=${seal(session(nonce))}`));
  assert.strictEqual(
    resealedFirst429, LIMIT + 1 - spent,
    `re-sealing an unchanged session must not reset its bucket: ${spent} requests were already spent, so the 429 belongs on request ${LIMIT + 1 - spent} of the remainder, not ${resealedFirst429}`
  );

  /*
   * Distinct sessions stay independent: the limit is per session, not global.
   * A distinct session must reach CSRF issuance with its own bucket.
   */
  const otherSession = await call(`nv_session=${seal(session('b'.repeat(48)))}`);
  assert.notStrictEqual(
    otherSession, 429,
    `a different session must have its own bucket, got ${otherSession}`
  );

  console.log('rate-limit-server-contract: ok');
  child.kill('SIGTERM');
})().catch(error => {
  child.kill('SIGTERM');
  console.error(error.message);
  process.exitCode = 1;
});
