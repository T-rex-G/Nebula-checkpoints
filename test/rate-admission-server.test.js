'use strict';

/*
 * API rate admission through the real server, against an isolated PostgreSQL
 * database, with synthetic accounts, synthetic addresses and an identity
 * provider whose keys are generated here (ADR-105). Nothing reaches a real
 * provider.
 *
 * Each claim is a check of its own, and every check runs, so one run shows
 * every claim that holds and every one that does not.
 *
 *   - A counter that answers without a usable count admits nothing: the API
 *     answers RATE_LIMIT_UNAVAILABLE, and a webhook delivery is refused.
 *   - Accounts behind one address are counted as themselves: one account
 *     spending its allowance leaves the other's whole.
 *   - Anonymous traffic from an address cannot spend a signed-in account's
 *     allowance, nor keep a person at that address from signing in.
 *   - One account is one allowance across its sessions and the instances that
 *     serve it, and neither a confirmation nor a new sign-in resets it.
 *   - A sign-in is counted as the subject its token names however its request
 *     is spelled or framed -- any spelling the route answers, a body declared
 *     past a token's size or sent in chunks -- on every instance, and no
 *     session is made past that allowance.
 *   - A session that opens nothing -- replaced, signed out, expired, waiting
 *     for confirmation, its principal suspended, or a value never issued --
 *     is counted as the address it came from.
 *   - Where accounts sign in, a GitHub session cookie opens nothing, and is
 *     counted as the address it came from.
 *   - The addresses of one IPv6 /64 are one network, and an IPv4 address is
 *     one network however its socket spelled it.
 *   - A webhook sender's counter keys are not its address, and the senders of
 *     one /64 cannot make an unbounded number of counters between them.
 *   - Signing out, and confirming a session whose confirmation lapsed, work
 *     from an address an anonymous flood has spent.
 *   - Accounts sharing one network share its aggregate: many of them at their
 *     whole allowance are bounded together.
 *   - Where GitHub signs people in, a sealed session keeps its own allowance;
 *     a webhook sender keeps its own per hook; a refusal says when to retry;
 *     and the limit answers again once its counter does.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { Client, Pool } = require('pg');
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { createIdentityDirectory } = require('../apps/api/src/modules/identity-access/index.ts');
const { KEY_PURPOSES, deriveKey } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const { createSessionSeal } = require('../apps/api/src/platform/authorization/session-cookie.ts');
const { RateLimitStore } = require('../apps/api/src/platform/rate-limit/rate-limit-store.ts');
const grantsTool = require('../scripts/db-role-grants.js');

const root = path.join(__dirname, '..');
const ADMIN = process.env.NV_TEST_DATABASE_URL;
assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
const tag = crypto.randomBytes(5).toString('hex');
const DATABASE = `nv_rate_srv_${tag}`;
const OWNER = `nv_rate_owner_${tag}`;
const RUNTIME = `nv_rate_runtime_${tag}`;
const ISSUER = 'https://fixture-rate.clerk.accounts.dev';
const PUBLISHABLE = `pk_test_${Buffer.from('fixture-rate.clerk.accounts.dev$').toString('base64')}`;
const SHARED_SECRET = crypto.randomBytes(40).toString('hex');
const LIMIT = 300;
const secretOf = () => crypto.randomBytes(18).toString('hex');
const urlAs = (role, password) => { const url = new URL(ADMIN); url.pathname = `/${DATABASE}`; url.username = role; url.password = password; url.searchParams.set('sslmode', 'disable'); return url.toString(); };
const decided = { actor: 'fixture-operator', reason: 'decided in the rate admission server regression' };
const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KEYS = JSON.stringify({ keys: [{ ...signing.publicKey.export({ format: 'jwk' }), kid: 'ins_fixture', alg: 'RS256', use: 'sig' }] });
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const { seal } = createSessionSeal(deriveKey(SHARED_SECRET, KEY_PURPOSES.SESSION_CONTENT));
const children = [];
let logs = '';

async function onAdmin(work) { const admin = new Client({ connectionString: ADMIN }); await admin.connect(); try { return await work(admin); } finally { await admin.end(); } }

async function startServer(port, env, preload = []) {
  const child = spawn(process.execPath, [...preload.flatMap(file => ['-r', file]), serverEntry()], {
    cwd: root,
    env: {
      ...process.env, NODE_ENV: 'test', PORT: String(port), SESSION_SECRET: SHARED_SECRET, NV_DB_INSECURE: '1', NV_TRUSTED_PROXIES: '127.0.0.1,::1',
      NV_ALPHA_ACCESS_MODE: 'off', NV_DATABASE_MIGRATION_MODE: 'verify', NV_DEPLOYMENT_PROFILE: 'local', NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn', ...env
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  children.push(child);
  child.stdout.on('data', chunk => { logs += chunk; });
  child.stderr.on('data', chunk => { logs += chunk; });
  /* `from` is the client address the trusted proxy in front of the server reports. */
  const ask = async (route, { cookie, method = 'GET', body, from, raw } = {}) => {
    const headers = { 'x-nv': '1', 'content-type': 'application/json' };
    if (cookie) headers.cookie = cookie;
    if (from) headers['x-forwarded-for'] = from;
    const response = await fetch(`http://127.0.0.1:${port}${route}`, {
      method, headers, body: raw !== undefined ? raw : body ? JSON.stringify(body) : undefined, redirect: 'manual', signal: AbortSignal.timeout(15000)
    });
    const text = await response.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { parsed = text; }
    const setCookie = response.headers.get('set-cookie') || '';
    return { status: response.status, body: parsed, setCookie, cookie: setCookie.split(';')[0], headers: response.headers };
  };
  const deadline = Date.now() + 20000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`Server exited: ${logs}`);
    try { if ((await ask('/readyz')).status === 200) break; } catch { /* not listening yet */ }
    if (Date.now() >= deadline) throw new Error(`The server was not ready\n${logs}`);
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  return ask;
}

/* n requests, a few at a time; the count of each status. */
async function burst(n, send, concurrency = 8) {
  const tally = {};
  let next = 0;
  await Promise.all(Array.from({ length: concurrency }, async () => {
    for (;;) {
      const i = next++;
      if (i >= n) return;
      const { status } = await send(i);
      tally[status] = (tally[status] || 0) + 1;
    }
  }));
  return tally;
}

const outcomes = [];
async function check(name, work) {
  try {
    await work();
    outcomes.push({ name, ok: true });
    console.log(`ok   - ${name}`);
  } catch (error) {
    outcomes.push({ name, ok: false, error });
    console.log(`FAIL - ${name}\n       ${String(error && error.message || error).split('\n').join('\n       ')}`);
  }
}

/* A store answer a misbehaving driver could give, through the store's own interface. */
async function storeAnswers() {
  for (const [label, answer] of [
    ['no row', { rows: [] }], ['no rows field', {}], ['nothing at all', undefined], ['a null count', { rows: [{ request_count: null }] }],
    ['a count that is not a number', { rows: [{ request_count: 'many' }] }], ['a zero count', { rows: [{ request_count: 0 }] }],
    ['a negative count', { rows: [{ request_count: -4 }] }], ['a fractional count', { rows: [{ request_count: 2.5 }] }],
    ['an unsafe count', { rows: [{ request_count: 2 ** 60 }] }], ['two rows', { rows: [{ request_count: 1 }, { request_count: 1 }] }]
  ]) {
    const store = new RateLimitStore({ pool: { query: async () => answer } });
    await check(`the store refuses to decide on ${label}`, async () => {
      const outcome = await store.count({ namespace: 'api', key: 'k', windowMs: 60000, limit: LIMIT }).then(value => ({ value }), error => ({ error }));
      assert(outcome.error, `answered ${JSON.stringify(outcome.value)} instead of failing`);
      assert.equal(outcome.error.code, 'RATE_LIMIT_STORE_UNAVAILABLE');
    });
  }
}

async function main() {
  await storeAnswers();

  const [ownerPassword, runtimePassword] = [secretOf(), secretOf()];
  let owner;
  const control = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'nv-rate-')), 'counter-mode');
  fs.writeFileSync(control, '');
  await onAdmin(async admin => {
    await admin.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${ownerPassword}' NOSUPERUSER CREATEROLE`);
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${OWNER}`);
  });
  try {
    owner = new Pool({ connectionString: urlAs(OWNER, ownerPassword), max: 3 });
    owner.on('error', () => {});
    const migrator = await owner.connect();
    await runMigrations(migrator, { directory: path.join(root, 'db/migrations'), logger: null });
    migrator.release();
    await owner.query(`CREATE ROLE ${RUNTIME} LOGIN PASSWORD '${runtimePassword}'`);
    for (const statement of (await grantsTool.main(['statements', RUNTIME, OWNER, DATABASE])).statements) await owner.query(statement);
    const operator = createIdentityDirectory({ pool: () => owner });
    const DATABASE_URL = urlAs(RUNTIME, runtimePassword);

    /* 1. A counter that cannot be read admits nothing. */
    const faulty = await startServer(await freePort(), { DATABASE_URL, NV_FIXTURE_RATE_COUNTER_FILE: control }, ['./test/fixtures/rate-counter-answers.js']);
    await check('with a readable counter, the API and webhooks answer as usual', async () => {
      assert.equal((await faulty('/api/version', { from: '192.0.2.10' })).status, 200);
      assert.equal((await faulty(`/hooks/github/${'c'.repeat(32)}`, { method: 'POST', raw: '{}', from: '192.0.2.10' })).status, 404);
    });
    for (const mode of ['no-row', 'null-count', 'not-a-number', 'zero', 'fraction']) {
      fs.writeFileSync(control, mode);
      await check(`a counter answering ${mode} admits no API request`, async () => {
        const answer = await faulty('/api/version', { from: '192.0.2.11' });
        assert.deepEqual([answer.status, answer.body && answer.body.code], [503, 'RATE_LIMIT_UNAVAILABLE']);
      });
      await check(`a counter answering ${mode} admits no webhook delivery`, async () => {
        assert.equal((await faulty(`/hooks/github/${'c'.repeat(32)}`, { method: 'POST', raw: '{}', from: '192.0.2.11' })).status, 429);
      });
    }
    fs.writeFileSync(control, '');
    await check('once its counter answers again, the limit admits again', async () => {
      assert.equal((await faulty('/api/version', { from: '192.0.2.11' })).status, 200);
    });
    await check('where GitHub signs people in, a sealed session keeps its own allowance beside its address', async () => {
      const from = '192.0.2.12';
      const flood = await burst(LIMIT + 5, () => faulty('/api/version', { from }));
      assert.equal(flood[200], LIMIT, JSON.stringify(flood));
      const sealed = `nv_session=${seal({ security: { sessionNonce: crypto.randomBytes(24).toString('hex') }, accounts: [] })}`;
      assert.equal((await faulty('/api/version', { cookie: sealed, from })).status, 200);
    });
    await check('a webhook sender keeps its allowance per hook, and a refusal says when to retry', async () => {
      const hook = crypto.randomBytes(16).toString('hex');
      const spent = await burst(121, () => faulty(`/hooks/github/${hook}`, { method: 'POST', raw: '{}', from: '192.0.2.13' }));
      assert.deepEqual([spent[404], spent[429]], [120, 1], JSON.stringify(spent));
      assert.equal((await faulty(`/hooks/github/${crypto.randomBytes(16).toString('hex')}`, { method: 'POST', raw: '{}', from: '192.0.2.13' })).status, 404, 'another hook is another allowance');
      const refused = await faulty('/api/version', { from: '192.0.2.12' });
      const wait = Number(refused.headers.get('retry-after'));
      assert.equal(refused.status, 429);
      assert(Number.isInteger(wait) && wait >= 1 && wait <= 60, `Retry-After: ${refused.headers.get('retry-after')}`);
    });

    /* 2. Two instances where accounts sign in with the identity provider, sharing the database. */
    const portA = await freePort();
    const portB = await freePort();
    const originOf = port => `http://127.0.0.1:${port}`;
    const accountsEnv = port => ({
      DATABASE_URL, NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: originOf(port),
      NV_CLERK_JWKS: KEYS, NV_CLERK_PUBLISHABLE_KEY: PUBLISHABLE
    });
    const one = await startServer(portA, accountsEnv(portA));
    const two = await startServer(portB, accountsEnv(portB));
    const now = () => Math.floor(Date.now() / 1000);
    const token = (sub, sid, port) => {
      const head = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'ins_fixture' })}.${encode({ iss: ISSUER, azp: originOf(port), sub, sid, iat: now() - 1, nbf: now() - 10, exp: now() + 59, v: 2, jti: crypto.randomBytes(8).toString('hex') })}`;
      return `${head}.${crypto.sign('sha256', Buffer.from(head), signing.privateKey).toString('base64url')}`;
    };
    const instances = new Map([[one, portA], [two, portB]]);
    const signIn = async (ask, from, sub, sid, presented) => {
      const answer = await ask('/api/account/session', { method: 'POST', body: { token: token(sub, sid, instances.get(ask)) }, cookie: presented, from });
      return { status: answer.status, cookie: answer.status === 200 ? answer.cookie : null, body: answer.body };
    };
    const signedIn = async (ask, from, sub, sid, presented) => {
      const outcome = await signIn(ask, from, sub, sid, presented);
      assert.equal(outcome.status, 200, `the sign-in of ${sub} was refused: ${JSON.stringify(outcome.body)}`);
      return outcome.cookie;
    };
    /* A sign-in sent as asked: its route spelled any way, its body declared at its length or sent in chunks with none declared. */
    const signInAs = (ask, route, from, sub, sid, { chunked = false, padding = 0 } = {}) => new Promise((resolve, reject) => {
      const port = instances.get(ask);
      const body = Buffer.from(JSON.stringify({ token: token(sub, sid, port), ...(padding ? { padding: ' '.repeat(padding) } : {}) }));
      const headers = { 'x-nv': '1', 'content-type': 'application/json', 'x-forwarded-for': from, ...(chunked ? {} : { 'content-length': String(body.length) }) };
      const sent = http.request({ host: '127.0.0.1', port, method: 'POST', path: route, headers }, response => {
        response.resume();
        response.on('end', () => resolve(response.statusCode));
      });
      sent.on('error', reject);
      if (chunked) { sent.write(body.subarray(0, 16)); sent.write(body.subarray(16)); } else sent.write(body);
      sent.end();
    });
    const principalOf = async subject => (await owner.query(
      `SELECT principal_id FROM nv_external_identities WHERE provider = 'clerk' AND subject = $1`, [subject])).rows[0].principal_id;
    const lineageOf = cookie => cookie.split('=')[1].split('.')[0];
    const anonymous = (ask, from, n = LIMIT + 10) => burst(n, () => ask('/api/version', { from }));

    await check('accounts behind one address are counted as themselves', async () => {
      const from = '198.51.100.21';
      const a = await signedIn(one, from, 'user_rateA', 'sess_rateA');
      const b = await signedIn(one, from, 'user_rateB', 'sess_rateB');
      const spent = await burst(LIMIT + 10, () => one('/api/account', { cookie: a, from }));
      const other = await one('/api/account', { cookie: b, from });
      assert.equal(other.status, 200, `account B was refused after A spent its allowance (${JSON.stringify(spent)})`);
      assert.equal(spent[200], LIMIT, `account A was admitted ${spent[200]} times: ${JSON.stringify(spent)}`);
      assert.equal(spent[429], 10, JSON.stringify(spent));
      assert.equal((await one('/api/account', { cookie: a, from })).status, 429, 'account A stays refused');
    });

    await check('anonymous traffic from an address cannot spend an account\'s allowance or keep anyone from signing in', async () => {
      const from = '198.51.100.22';
      const c = await signedIn(one, from, 'user_rateC', 'sess_rateC');
      const flood = await anonymous(one, from);
      assert(flood[429] > 0, `the anonymous flood was never refused: ${JSON.stringify(flood)}`);
      assert(flood[200] <= LIMIT, JSON.stringify(flood));
      assert.equal((await one('/api/version', { from })).status, 429, 'the address stays refused while anonymous');
      assert.equal((await one('/api/account', { cookie: c, from })).status, 200, 'an account signed in at the address is admitted as itself');
      const fresh = await signIn(one, from, 'user_rateD', 'sess_rateD');
      assert.equal(fresh.status, 200, `a sign-in at the flooded address was refused: ${JSON.stringify(fresh.body)}`);
      assert.equal((await one('/api/account', { cookie: fresh.cookie, from })).status, 200, 'and the account it signs in is admitted as itself');
      assert.equal(await signInAs(one, '/API/account/session/', from, 'user_rateD', 'sess_rateD2'), 200, 'as is a sign-in spelled another way the route answers');
    });

    await check('a sign-in is counted as its subject however its request is spelled or framed, on every instance', async () => {
      const from = '198.51.100.27';
      const forms = [['/api/account/session/', {}], ['/API/Account/Session', {}], ['/api/account/session', { padding: 20000 }], ['/api/account/session', { chunked: true }]];
      const sessionsOfS = async () => Number((await owner.query(
        `SELECT count(*) FROM nv_account_sessions s JOIN nv_external_identities i ON i.principal_id = s.principal_id WHERE i.provider = 'clerk' AND i.subject = 'user_rateS'`
      )).rows[0].count);
      let sid = 0;
      for (const [i, [route, framing]] of forms.entries()) {
        assert.equal(await signInAs(i % 2 ? two : one, route, from, 'user_rateS', `sess_rateS${sid++}`, framing), 200, `${route} ${JSON.stringify(framing)} signs in within the allowance`);
      }
      const spent = await burst(LIMIT - forms.length, async () => ({ status: await signInAs(one, '/api/account/session', from, 'user_rateS', `sess_rateS${sid++}`) }));
      assert.deepEqual(spent, { 200: LIMIT - forms.length }, JSON.stringify(spent));
      const made = await sessionsOfS();
      for (const ask of [one, two]) {
        for (const [route, framing] of [['/api/account/session', {}], ...forms]) {
          const status = await signInAs(ask, route, '203.0.113.27', 'user_rateS', `sess_rateS${sid++}`, framing);
          assert.equal(status, 429, `${route} ${JSON.stringify(framing)} past the subject's allowance, from another network, on instance ${ask === one ? 'one' : 'two'}`);
        }
      }
      assert.equal(await sessionsOfS(), made, 'no session is made past the allowance');
    });

    await check('one account is one allowance across its sessions and instances, and neither a confirmation nor a sign-in resets it', async () => {
      const from = '198.51.100.24';
      const e1 = await signedIn(one, from, 'user_rateE', 'sess_rateE1');
      const e2 = await signedIn(two, from, 'user_rateE', 'sess_rateE2');
      const routes = [[one, e1], [two, e2], [one, e2], [two, e1]];
      const spent = await burst(LIMIT + 10, i => { const [ask, cookie] = routes[i % routes.length]; return ask('/api/account', { cookie, from }); });
      assert.equal(spent[200], LIMIT, `account E was admitted ${spent[200]} times across two sessions and two instances: ${JSON.stringify(spent)}`);
      const confirmed = await signIn(two, from, 'user_rateE', 'sess_rateE1', e1);
      assert.equal(confirmed.status, 200, `a confirmation was refused: ${JSON.stringify(confirmed.body)}`);
      assert.notEqual(confirmed.cookie, e1);
      assert.equal((await one('/api/account', { cookie: confirmed.cookie, from })).status, 429, 'the confirmed value does not start a new allowance');
      const another = await signIn(two, from, 'user_rateE', 'sess_rateE3');
      assert.equal(another.status, 200, `a new sign-in was refused: ${JSON.stringify(another.body)}`);
      assert.equal((await two('/api/account', { cookie: another.cookie, from })).status, 429, 'a new session does not start a new allowance');
    });

    await check('a session that opens nothing is counted as the address it came from', async () => {
      const from = '198.51.100.25';
      const f1 = await signedIn(one, from, 'user_rateF', 'sess_rateF1');
      const f1b = await signedIn(one, from, 'user_rateF', 'sess_rateF1', f1);
      const f2 = await signedIn(one, from, 'user_rateF', 'sess_rateF2');
      assert.equal((await one('/api/account/session', { method: 'DELETE', cookie: f2, from })).status, 204);
      const g = await signedIn(one, from, 'user_rateG', 'sess_rateG');
      await operator.setPrincipalStatus({ principalId: await principalOf('user_rateG'), status: 'suspended', ...decided });
      const h = await signedIn(one, from, 'user_rateH', 'sess_rateH');
      /* A session's end only ever moves earlier, and stays after its start: the earliest end there is. */
      await owner.query(`UPDATE nv_account_sessions SET verified_until = created_at, expires_at = created_at + interval '1 millisecond' WHERE lineage = $1`, [lineageOf(h)]);
      const j = await signedIn(one, from, 'user_rateJ', 'sess_rateJ');
      await owner.query(`UPDATE nv_account_sessions SET verified_until = now() - interval '1 second' WHERE lineage = $1`, [lineageOf(j)]);
      const forged = `nv_account=${crypto.randomBytes(32).toString('hex')}.${crypto.randomBytes(32).toString('base64url')}`;
      const flood = await anonymous(one, from);
      assert(flood[429] > 0, JSON.stringify(flood));
      for (const [label, cookie] of [['a replaced value', f1], ['a signed-out session', f2], ['a suspended principal\'s session', g],
        ['an expired session', h], ['a session waiting for confirmation', j], ['a value never issued', forged]]) {
        assert.equal((await one('/api/version', { cookie, from })).status, 429, `${label} was not counted as its address`);
      }
      assert.equal((await one('/api/version', { cookie: f1b, from })).status, 200, 'the live session is admitted as its account');
    });

    await check('signing out, and confirming a lapsed session, work from an address an anonymous flood has spent', async () => {
      const from = '198.51.100.27';
      const k = await signedIn(one, from, 'user_rateK', 'sess_rateK');
      const l = await signedIn(one, from, 'user_rateL', 'sess_rateL');
      await owner.query(`UPDATE nv_account_sessions SET verified_until = now() - interval '1 second' WHERE lineage = ANY($1)`, [[lineageOf(k), lineageOf(l)]]);
      const flood = await anonymous(one, from);
      assert(flood[429] > 0, JSON.stringify(flood));
      assert.equal((await one('/api/account', { cookie: l, from })).status, 429, 'a lapsed session is counted as its address');
      assert.equal((await one('/api/account/session', { method: 'DELETE', cookie: k, from })).status, 204, 'its sign-out is counted as the session it ends');
      const confirmed = await signIn(one, from, 'user_rateL', 'sess_rateL', l);
      assert.equal(confirmed.status, 200, `the confirmation was refused: ${JSON.stringify(confirmed.body)}`);
      assert.equal((await one('/api/account', { cookie: confirmed.cookie, from })).status, 200, 'and the confirmed session is its account again');
    });

    await check('accounts sharing one network share its aggregate', async () => {
      const from = '198.51.100.26';
      const cookies = [];
      for (let i = 0; i < 11; i += 1) cookies.push(await signedIn(one, from, `user_rateM${i}`, `sess_rateM${i}`));
      const spent = await burst(11 * LIMIT, i => one('/api/version', { cookie: cookies[i % 11], from }), 12);
      assert(spent[429] > 0, `eleven accounts at their whole allowance were never refused together: ${JSON.stringify(spent)}`);
      assert(spent[200] <= 10 * LIMIT - 11, `the network admitted ${spent[200]}: ${JSON.stringify(spent)}`);
      assert.equal((await one('/api/version', { cookie: cookies[0], from: '198.51.100.28' })).status, 200, 'an account of the spent network is admitted from another');
    });

    await check('where accounts sign in, a GitHub session cookie is counted as the address it came from', async () => {
      const from = '198.51.100.23';
      const flood = await anonymous(one, from);
      assert(flood[429] > 0, JSON.stringify(flood));
      for (let i = 0; i < 3; i += 1) {
        const legacy = `nv_session=${seal({ sid: crypto.randomBytes(24).toString('hex') })}`;
        assert.equal((await one('/api/version', { cookie: legacy, from })).status, 429, `GitHub session ${i + 1} opened an allowance of its own`);
      }
    });

    await check('the addresses of one IPv6 /64 are one network', async () => {
      const spent = await burst(LIMIT + 10, i => one('/api/version', { from: `2001:db8:a1:8:${(i + 1).toString(16)}::1` }));
      assert.equal(spent[200], LIMIT, `distinct addresses of one /64 were admitted ${spent[200]} times: ${JSON.stringify(spent)}`);
    });

    await check('an IPv4 address is one network however the socket spelled it', async () => {
      const spent = await burst(LIMIT, () => one('/api/version', { from: '::ffff:203.0.113.9' }));
      assert.equal(spent[200], LIMIT, JSON.stringify(spent));
      assert.equal((await one('/api/version', { from: '203.0.113.9' })).status, 429, 'the plain spelling opened an allowance of its own');
    });

    /* Where accounts sign in, hook deliveries are retired (NX-2): refused 410 before anything is counted or written. */
    await check('where accounts sign in, a hook delivery is retired before anything is counted', async () => {
      const counted = async () => (await owner.query(`SELECT count(*)::int AS n FROM nv_rate_limit_buckets WHERE bucket_namespace = 'webhook'`)).rows[0].n;
      const before = await counted();
      const spent = await burst(50, () => one(`/hooks/github/${crypto.randomBytes(16).toString('hex')}`, { method: 'POST', raw: '{}', from: '192.0.2.51' }));
      assert.deepEqual(spent, { 410: 50 }, JSON.stringify(spent));
      assert.equal(await counted(), before, 'no webhook counter is written');
    });

    /* The webhook limiter itself, where the GitHub profile still takes deliveries. */
    const github = await startServer(await freePort(), { DATABASE_URL });
    await check('a webhook sender\'s counter key is not its address', async () => {
      const hook = crypto.randomBytes(16).toString('hex');
      assert.equal((await github(`/hooks/github/${hook}`, { method: 'POST', raw: '{}', from: '192.0.2.50' })).status, 404);
      const unkeyed = crypto.createHash('sha256').update(`nv/rate-limit/webhook\u001f192.0.2.50|${hook}`, 'utf8').digest('hex');
      const found = await owner.query(`SELECT 1 FROM nv_rate_limit_buckets WHERE bucket_namespace = 'webhook' AND bucket_key = $1`, [unkeyed]);
      assert.equal(found.rowCount, 0, 'the webhook counter is keyed by a digest anyone can compute from the sender\'s address');
    });

    await check('the webhook senders of one IPv6 /64 cannot make unbounded counters between them', async () => {
      const spent = await burst(1300, i => github(`/hooks/github/${crypto.randomBytes(16).toString('hex')}`, {
        method: 'POST', raw: '{}', from: `2001:db8:a1:10:${(i >> 8).toString(16)}:${(i & 255).toString(16)}::1`
      }), 16);
      assert(spent[429] > 0, `1300 senders of one /64 were never refused: ${JSON.stringify(spent)}`);
      const counters = await owner.query(`SELECT count(*)::int AS n FROM nv_rate_limit_buckets WHERE bucket_namespace = 'webhook'`);
      assert(counters.rows[0].n <= 1300, JSON.stringify(counters.rows[0]));
    });
  } finally {
    for (const child of children) if (child.exitCode === null) child.kill('SIGTERM');
    if (owner) await owner.end().catch(() => {});
    await new Promise(resolve => setTimeout(resolve, 300));
    await onAdmin(async admin => {
      await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
      await admin.query(`DROP ROLE IF EXISTS ${RUNTIME}`);
      await admin.query(`DROP ROLE IF EXISTS ${OWNER}`);
    }).catch(error => console.error('cleanup:', error.message));
  }
  const failed = outcomes.filter(outcome => !outcome.ok);
  console.log(`\n${outcomes.length - failed.length} of ${outcomes.length} rate admission checks hold`);
  if (failed.length) {
    process.exitCode = 1;
    return;
  }
  console.log('rate admission server: ok');
}

main().catch(error => {
  console.error(error);
  console.error(logs.split('\n').slice(-40).join('\n'));
  process.exitCode = 1;
});
