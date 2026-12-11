'use strict';

/*
 * The API answers only while its database is ready (ADR-103), on the running
 * server against PostgreSQL, in the verify mode a hosted deployment runs.
 *
 *   - A release newer than its database (the candidate on 036, without 037):
 *     liveness answers, readiness reports the mismatch, the build and the
 *     trust set stay readable, and every other API request -- the account
 *     sign-in among them -- is refused 503 DATABASE_SCHEMA_MISMATCH with
 *     nothing written to any table. Applying 037 while it runs recovers it
 *     without a restart: the same requests reach their routes again.
 *   - A release older than its database (a migration this release does not
 *     know is recorded): refused the same way at startup, and recovered when
 *     the record matches again. This is the behaviour that used to keep
 *     serving sign-ins.
 *   - A database that cannot be reached: every API request refused 503
 *     before any route runs -- by the rate admission, whose counter lives in
 *     the same database and which refuses RATE_LIMIT_UNAVAILABLE when it
 *     cannot count, or by this boundary, DATABASE_NOT_READY -- liveness
 *     still answering, so the host does not restart an instance for it.
 *     test/database-readiness.test.js holds DATABASE_NOT_READY and the
 *     bounded wait exactly.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { disposableDatabase } = require('./helpers/disposable-database');
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');

const root = path.join(__dirname, '..');
const MIGRATIONS = path.join(root, 'db', 'migrations');
const ISSUER = 'https://fixture-readiness.clerk.accounts.dev';
const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KEYS = JSON.stringify({ keys: [{ ...signing.publicKey.export({ format: 'jwk' }), kid: 'ins_fixture', alg: 'RS256', use: 'sig' }] });
const ACCOUNTS = Object.freeze({
  NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: 'http://127.0.0.1', NV_CLERK_JWKS: KEYS,
  NV_CLERK_PUBLISHABLE_KEY: `pk_test_${Buffer.from('fixture-readiness.clerk.accounts.dev$').toString('base64')}`
});
const children = [];
let output = '';

async function start(databaseUrl) {
  const port = await freePort();
  const child = spawn(process.execPath, [serverEntry()], {
    cwd: root,
    env: {
      PATH: process.env.PATH, NODE_ENV: 'test', PORT: String(port), SESSION_SECRET: crypto.randomBytes(40).toString('hex'), NV_DB_INSECURE: '1',
      NV_ALPHA_ACCESS_MODE: 'off', NV_DATABASE_MIGRATION_MODE: 'verify', NV_DEPLOYMENT_PROFILE: 'local', NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn',
      DATABASE_URL: databaseUrl, ...ACCOUNTS
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  children.push(child);
  let mine = '';
  const record = chunk => { output += chunk; mine += chunk; };
  child.stdout.on('data', record);
  child.stderr.on('data', record);
  const deadline = Date.now() + 30000;
  while (!mine.includes(`:${port}`)) {
    if (child.exitCode !== null) throw new Error(`the server exited: ${mine.slice(-400)}`);
    if (Date.now() > deadline) throw new Error('the server did not start');
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  const ask = async (route, { method = 'GET', body } = {}) => {
    const response = await fetch(`http://127.0.0.1:${port}${route}`, {
      method, headers: { 'x-nv': '1', 'content-type': 'application/json', authorization: 'Bearer not-a-token' },
      body: body ? JSON.stringify(body) : undefined, redirect: 'manual', signal: AbortSignal.timeout(20000)
    });
    const text = await response.text();
    let parsed = text;
    try { parsed = JSON.parse(text); } catch {}
    return { status: response.status, body: parsed, retryAfter: response.headers.get('retry-after'), cacheControl: response.headers.get('cache-control') };
  };
  return { ask, child };
}

/*
 * Every table's row count, to show a refused request wrote nothing anywhere.
 * The rate admission before the boundary counts each request in its own
 * table, as it must while the database is not ready (abuse protection is not
 * suspended by an outage), so that table alone is left out.
 */
async function rowCounts(client) {
  const tables = await client.query("SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename <> 'nv_rate_limit_buckets' ORDER BY tablename");
  const counts = {};
  for (const { tablename } of tables.rows) counts[tablename] = Number((await client.query(`SELECT count(*)::int AS n FROM "${tablename}"`)).rows[0].n);
  return counts;
}

async function until(check, what, ms = 45000) {
  const deadline = Date.now() + ms;
  for (;;) {
    if (await check()) return;
    if (Date.now() > deadline) throw new Error(`${what} did not happen within ${ms} ms`);
    await new Promise(resolve => setTimeout(resolve, 500));
  }
}

/* What the API answers while the database is not ready, for the routes behind the boundary. */
const REFUSED = [['GET', '/api/config'], ['GET', '/api/capabilities'], ['GET', '/api/account'], ['POST', '/api/account/session'], ['DELETE', '/api/account/session'], ['GET', '/api/workspaces/current']];

process.exitCode = 1;
(async () => {
  const database = await disposableDatabase('readiness');
  const partial = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-readiness-'));
  try {
    for (const file of fs.readdirSync(MIGRATIONS)) if (!file.startsWith('037_')) fs.copyFileSync(path.join(MIGRATIONS, file), path.join(partial, file));
    const admin = await database.client();
    try {
      await runMigrations(admin, { directory: partial });
      assert.equal((await admin.query('SELECT max(migration_id) AS head FROM nv_schema_migrations')).rows[0].head, '036_account_workspaces');

      /* The candidate on 036. */
      const newer = await start(database.url);
      const before = await rowCounts(admin);
      assert.equal((await newer.ask('/healthz')).status, 200, 'liveness answers');
      const readyz = await newer.ask('/readyz');
      assert.equal(readyz.status, 503);
      assert.equal(readyz.body.database, 'migration-mismatch');
      assert.equal((await newer.ask('/api/version')).status, 200, 'which build is answering stays readable');
      assert.equal((await newer.ask('/api/account/keys')).status, 200, 'the trust set stays readable');
      for (const [method, route] of REFUSED) {
        const answer = await newer.ask(route, { method, body: method === 'POST' ? {} : undefined });
        assert.equal(answer.status, 503, `${method} ${route} on 036`);
        assert.equal(answer.body.code, 'DATABASE_SCHEMA_MISMATCH', `${method} ${route} names the mismatch`);
        assert.equal(answer.retryAfter, '60');
        assert.equal(answer.cacheControl, 'no-store');
      }
      assert.deepStrictEqual(await rowCounts(admin), before, 'nothing was written to any table');
      console.log(`  ok  the candidate on 036: liveness, version and trust set answer; ${REFUSED.length} API requests refused 503 DATABASE_SCHEMA_MISMATCH; nothing written`);

      /* 037 applied while it runs: recovered without a restart. */
      const applied = Date.now();
      await runMigrations(admin, { directory: MIGRATIONS });
      await until(async () => (await newer.ask('/api/config')).status === 200, 'recovery after 037');
      const recoveredIn = Date.now() - applied;
      assert.equal((await newer.ask('/readyz')).status, 200);
      const signIn = await newer.ask('/api/account/session', { method: 'POST', body: {} });
      assert.notEqual(signIn.status, 503, 'the sign-in reaches its route again');
      assert.notEqual(signIn.body.code, 'DATABASE_SCHEMA_MISMATCH');
      console.log(`  ok  037 applied while it ran: ready again in ${Math.round(recoveredIn / 1000)} s without a restart; the sign-in reaches its route (${signIn.status} ${signIn.body.code})`);
      newer.child.kill('SIGTERM');

      /* A release older than its database: a migration it does not know is recorded. */
      await admin.query("INSERT INTO nv_schema_migrations(migration_id, checksum) VALUES('099_from_a_later_release', 'x')");
      const older = await start(database.url);
      const olderBefore = await rowCounts(admin);
      assert.equal((await older.ask('/healthz')).status, 200);
      assert.equal((await older.ask('/readyz')).status, 503);
      for (const [method, route] of REFUSED) {
        const answer = await older.ask(route, { method, body: method === 'POST' ? {} : undefined });
        assert.equal(answer.status, 503, `${method} ${route} with a later migration recorded`);
        assert.equal(answer.body.code, 'DATABASE_SCHEMA_MISMATCH');
      }
      assert.deepStrictEqual(await rowCounts(admin), olderBefore, 'nothing was written to any table');
      await admin.query("DELETE FROM nv_schema_migrations WHERE migration_id = '099_from_a_later_release'");
      await until(async () => (await older.ask('/api/config')).status === 200, 'recovery after the record matched');
      console.log('  ok  a release older than its database is refused the same way (no sign-in served), and recovers when the record matches');
      older.child.kill('SIGTERM');
    } finally {
      await admin.end();
    }

    /* A database that cannot be reached. */
    const unreachable = await start('postgresql://nobody:nothing@127.0.0.1:9/none?sslmode=disable');
    assert.equal((await unreachable.ask('/healthz')).status, 200, 'liveness answers, so the host does not restart the instance');
    assert.equal((await unreachable.ask('/readyz')).status, 503);
    for (const [method, route] of REFUSED) {
      const started = Date.now();
      const answer = await unreachable.ask(route, { method, body: method === 'POST' ? {} : undefined });
      assert.equal(answer.status, 503, `${method} ${route} without a database`);
      assert(['RATE_LIMIT_UNAVAILABLE', 'DATABASE_NOT_READY'].includes(answer.body.code), `${method} ${route}: ${answer.body.code}`);
      assert(Date.now() - started < 12000, 'the wait is bounded');
    }
    console.log(`  ok  an unreachable database: ${REFUSED.length} API requests refused 503 before any route ran, within the bounded wait; liveness answers`);
    process.exitCode = 0;
  } finally {
    for (const child of children) if (child.exitCode === null) child.kill('SIGKILL');
    fs.rmSync(partial, { recursive: true, force: true });
    await database.drop();
  }
})().catch(error => {
  console.error(error);
  console.error(output.slice(-3000));
  process.exitCode = 1;
});
