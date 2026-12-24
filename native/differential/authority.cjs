#!/usr/bin/env node
'use strict';
/*
 * The native workspace contract beside its TypeScript reference, on one
 * database (Genesis NX-3, ADR-111).
 *
 * A disposable database is built by the server's own migration runner. The
 * reference is the server's own code: its session persistence, its account
 * guards and its contract route (registerAccountSessionRoutes), as the
 * server's runtime role. The native control plane reads the same rows through
 * a role that may only read. Every row is synthetic. For each case both are
 * asked with the same cookie, and must give the same status and the same body
 * (but its support reference). The native answer also must write no cookie
 * and nothing in the database, and is never cached.
 *
 * The control plane must also refuse to start as the server's runtime role or
 * as the database's owner: both may write what the authority reads.
 *
 * Usage: node native/differential/authority.cjs [--binary target/release/nv-control-plane]
 * NV_TEST_DATABASE_URL names the disposable PostgreSQL test service.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { Client, Pool } = require('pg');
const express = require('express');

const ROOT = path.resolve(__dirname, '..', '..');
const { runMigrations } = require(path.join(ROOT, 'apps/api/src/platform/persistence/migrations.ts'));
const identity = require(path.join(ROOT, 'apps/api/src/modules/identity-access/index.ts'));
const binding = require(path.join(ROOT, 'apps/api/src/modules/identity-access/domain/account-binding.ts'));
const { sendFailure } = require(path.join(ROOT, 'apps/api/src/http/errors.ts'));
const { readCookie } = require(path.join(ROOT, 'apps/api/src/platform/authorization/session-cookie.ts'));
const grantsTool = require(path.join(ROOT, 'scripts/db-role-grants.js'));
const { freePort } = require(path.join(ROOT, 'test/helpers/free-port'));

const ADMIN = process.env.NV_TEST_DATABASE_URL;
assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
// Databases and roles are created on this service: only one on this machine
// (as scripts/qualify-candidate-archive.js holds it), never a real database.
const LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '::1', '[::1]']);
assert(LOOPBACK_HOSTS.includes(new URL(ADMIN).hostname), 'NV_TEST_DATABASE_URL must name a loopback test server, never a real database');
const binaryAt = process.argv.indexOf('--binary');
const BINARY = path.resolve(ROOT, binaryAt > 0 ? process.argv[binaryAt + 1] : 'target/release/nv-control-plane');

const tag = crypto.randomBytes(5).toString('hex');
const DATABASE = `nv_native_authority_diff_${tag}`;
const OWNER = `nv_nad_owner_${tag}`;
const RUNTIME = `nv_nad_runtime_${tag}`;
const READER = `nv_nad_reader_${tag}`;
const secretOf = () => crypto.randomBytes(18).toString('hex');
const urlAs = (role, secret) => {
  const url = new URL(ADMIN);
  url.pathname = `/${DATABASE}`;
  url.username = role;
  url.password = secret;
  url.searchParams.set('sslmode', 'disable');
  return url.toString();
};
const CONTRACT = '/api/workspaces/current/contract';
const NATIVE_CONTRACT = '/api/native/v1/workspaces/current/contract';

/* GET `route` on `port` with each of `cookies` as its own Cookie header. */
function ask(port, route, cookies) {
  /* Raw headers, so a cookie can repeat; Node adds no Host to them, and its own server refuses a request without one. */
  const headers = ['Host', `127.0.0.1:${port}`];
  for (const cookie of cookies) headers.push('Cookie', cookie);
  return new Promise((resolve, reject) => {
    const request = http.request({ host: '127.0.0.1', port, path: route, method: 'GET', headers, timeout: 15000 }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolve({ status: response.statusCode, headers: response.headers, text: Buffer.concat(chunks).toString('utf8') }));
    });
    request.on('timeout', () => request.destroy(new Error(`${route} did not answer`)));
    request.on('error', reject);
    request.end();
  });
}

/* What both must agree on: the status and the body, without the support reference each mints. */
function comparable(response) {
  let body;
  try {
    body = JSON.parse(response.text);
  } catch {
    body = response.text;
  }
  if (body && typeof body === 'object') delete body.correlationId;
  return { status: response.status, body };
}

async function onAdmin(work) {
  const admin = new Client({ connectionString: ADMIN });
  await admin.connect();
  try {
    return await work(admin);
  } finally {
    await admin.end();
  }
}

/* The native control plane, as `role`; resolves once it answers, or with its exit when it refuses to start. */
function startNative(address) {
  return new Promise(resolve => {
    const port = freePort();
    const child = spawn(BINARY, [], {
      env: { PATH: process.env.PATH, NV_NATIVE_LISTEN: `127.0.0.1:${port}`, NV_NATIVE_AUTHORITY_DATABASE_URL: address, RUST_LOG: 'warn' },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let log = '';
    child.stdout.on('data', chunk => { log += chunk; });
    child.stderr.on('data', chunk => { log += chunk; });
    let settled = false;
    child.on('exit', code => {
      if (!settled) {
        settled = true;
        resolve({ child: null, port, exited: code, log: () => log });
      }
    });
    const deadline = Date.now() + 20000;
    const poll = async () => {
      if (settled) return;
      try {
        const health = await ask(port, '/healthz', []);
        if (health.status === 200) {
          settled = true;
          resolve({ child, port, exited: null, log: () => log });
          return;
        }
      } catch {}
      if (Date.now() > deadline) {
        settled = true;
        child.kill('SIGKILL');
        resolve({ child: null, port, exited: 'timeout', log: () => log });
        return;
      }
      setTimeout(poll, 50);
    };
    setTimeout(poll, 50);
  });
}

/* A principal, its personal workspace and its membership, written as the owner. */
async function account(owner) {
  const { rows } = await owner.query(
    `WITH p AS (INSERT INTO nv_identity_principals(principal_id) VALUES (gen_random_uuid()) RETURNING principal_id),
          w AS (INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id)
                SELECT gen_random_uuid(), 'personal', principal_id FROM p RETURNING workspace_id, owner_principal_id)
     INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role)
     SELECT workspace_id, owner_principal_id, 'owner' FROM w
     RETURNING principal_id::text AS principal, workspace_id::text AS workspace`);
  return rows[0];
}

/* A session row of `who` under `value`, as the server writes one. */
async function session(owner, who, value, { lineage = binding.accountSessionLineage(value) || binding.newAccountSessionLineage(), verified = '10 minutes', expires = '12 hours', seen = '0 seconds' } = {}) {
  await owner.query(
    `INSERT INTO nv_account_sessions(session_hash, lineage, principal_id, session_epoch, workspace_id, provider, authority, provider_session,
                                     created_at, verified_until, expires_at, last_seen_at)
     SELECT $1, $2, $3::uuid, p.session_epoch, $4::uuid, 'clerk', 'https://fixture.clerk.accounts.dev', $5,
            now() - interval '1 hour', COALESCE(now() + $6::interval, '-infinity'::timestamptz), now() + $7::interval, now() - $8::interval
       FROM nv_identity_principals p WHERE p.principal_id = $3::uuid`,
    [identity.accountSessionHash(value), lineage, who.principal, who.workspace, `sess_${crypto.randomBytes(6).toString('hex')}`, verified, expires, seen]);
}

const valueOf = lineage => binding.newAccountSessionValue(lineage || binding.newAccountSessionLineage());

async function main() {
  const [ownerSecret, runtimeSecret, readerSecret] = [secretOf(), secretOf(), secretOf()];
  const stops = [];
  let owner;
  await onAdmin(async admin => {
    await admin.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${ownerSecret}' NOSUPERUSER CREATEROLE`);
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${OWNER}`);
  });
  try {
    owner = new Pool({ connectionString: urlAs(OWNER, ownerSecret), max: 3 });
    owner.on('error', () => {});
    const migrator = await owner.connect();
    await runMigrations(migrator, { directory: path.join(ROOT, 'db/migrations'), logger: null });
    migrator.release();
    await owner.query(`CREATE ROLE ${RUNTIME} LOGIN PASSWORD '${runtimeSecret}'`);
    for (const statement of (await grantsTool.main(['statements', RUNTIME, OWNER, DATABASE])).statements) await owner.query(statement);
    /* The native reader: its four tables and the migration record, read, and nothing else. */
    await owner.query(`CREATE ROLE ${READER} LOGIN PASSWORD '${readerSecret}'`);
    await owner.query(`GRANT SELECT ON nv_account_sessions, nv_identity_principals, nv_account_workspaces, nv_account_workspace_members, nv_schema_migrations TO ${READER}`);

    /* The control plane refuses a role that may write what it reads. */
    for (const [who, address] of [['the server runtime role', urlAs(RUNTIME, runtimeSecret)], ['the owner', urlAs(OWNER, ownerSecret)]]) {
      const refused = await startNative(address);
      assert.notEqual(refused.exited, null, `the control plane started as ${who}`);
      assert.notEqual(refused.exited, 0, `the control plane started as ${who}`);
      assert.match(refused.log(), /refusing to start/, `the control plane's refusal as ${who} says why`);
      assert(!refused.log().includes(runtimeSecret) && !refused.log().includes(ownerSecret), 'the control plane logged a credential');
    }

    /* The reference: the server's own persistence, guards and route, as its runtime role. */
    const runtime = new Pool({ connectionString: urlAs(RUNTIME, runtimeSecret), max: 4 });
    runtime.on('error', () => {});
    stops.push(() => runtime.end());
    const sessions = identity.createAccountSessions({
      pool: () => runtime,
      directory: { admit: async () => { throw new Error('no sign-in in the differential'); } },
      guards: { consumeOnce: async () => false }
    });
    const app = express();
    identity.registerAccountSessionRoutes(app, {
      verifier: { verify() { throw new Error('no sign-in in the differential'); }, issuer: 'https://fixture.clerk.accounts.dev', trustSet: [] },
      sessions, fail: sendFailure, readCookie, production: () => false, admitSignIn: async () => false
    });
    const referencePort = freePort();
    const server = await new Promise(resolve => { const listening = app.listen(referencePort, '127.0.0.1', () => resolve(listening)); });
    stops.push(() => new Promise(resolve => server.close(resolve)));

    const native = await startNative(urlAs(READER, readerSecret));
    assert.equal(native.exited, null, `the control plane did not start as the reader: ${native.log()}`);
    stops.push(() => native.child.kill('SIGTERM'));
    const tail = native.log;
    assert(!tail().includes(readerSecret), 'the control plane logged its database credential');

    /* The rows. */
    const first = await account(owner);
    const second = await account(owner);
    const live = valueOf();
    await session(owner, first, live);
    const otherLive = valueOf();
    await session(owner, second, otherLive);
    const unconfirmed = valueOf();
    await session(owner, first, unconfirmed, { verified: '-1 minute' });
    const ended = valueOf();
    await session(owner, first, ended, { verified: '-2 minutes', expires: '-1 minute' });
    const lineage = binding.newAccountSessionLineage();
    const replaced = valueOf(lineage);
    await session(owner, first, replaced, { verified: null });
    await session(owner, first, valueOf(lineage));
    const orphaned = valueOf();
    await session(owner, first, orphaned, { verified: null });
    const stale = valueOf();
    await session(owner, first, stale, { seen: '1 day' });
    const suspendedAccount = await account(owner);
    const suspended = valueOf();
    await session(owner, suspendedAccount, suspended);
    const signedOutAccount = await account(owner);
    const signedOut = valueOf();
    await session(owner, signedOutAccount, signedOut);
    const untagged = `${binding.newAccountSessionLineage()}.${crypto.randomBytes(32).toString('base64url')}`;

    const cases = [
      ['no cookie', []],
      ['another cookie only', ['theme=dark']],
      ['an empty value', ['nv_account=']],
      ['a malformed value', ['nv_account=abc']],
      ['an injected value', ["nv_account=' OR 1=1 --"]],
      ['an upper-case lineage', [`nv_account=${live.toUpperCase()}`]],
      ['an unknown value', [`nv_account=${untagged}`]],
      ['a live session', [`nv_account=${live}`]],
      ['another principal\'s live session', [`nv_account=${otherLive}`]],
      ['a live session with whitespace', [`nv_account=  ${live}\t`]],
      ['a live session first of two', [`nv_account=${live}; nv_account=${untagged}`]],
      ['a live session second of two', [`nv_account=${untagged}; nv_account=${live}`]],
      ['a live session in a second header', ['theme=dark', `nv_account=${live}`]],
      ['an unconfirmed session', [`nv_account=${unconfirmed}`]],
      ['an ended session', [`nv_account=${ended}`]],
      ['a replaced value of a live session', [`nv_account=${replaced}`]],
      ['a replaced value of no live session', [`nv_account=${orphaned}`]],
      ['the production cookie in development', [`__Host-nv_account=${live}`]]
    ];
    const results = [];
    const compare = async (name, cookies) => {
      const nativeAnswer = await ask(native.port, NATIVE_CONTRACT, cookies);
      const referenceAnswer = await ask(referencePort, CONTRACT, cookies);
      assert.deepEqual(comparable(nativeAnswer), comparable(referenceAnswer), `native and reference differ on ${name}`);
      assert.equal(nativeAnswer.headers['set-cookie'], undefined, `the native answer to ${name} wrote a cookie`);
      assert.equal(nativeAnswer.headers['cache-control'], 'no-store', `the native answer to ${name} may be cached`);
      if (referenceAnswer.status === 200) assert.equal(referenceAnswer.headers['cache-control'], 'no-store');
      results.push({ name, status: nativeAnswer.status, code: comparable(nativeAnswer).body.code || 'contract' });
      return nativeAnswer;
    };
    for (const [name, cookies] of cases) await compare(name, cookies);

    /* Each admitted principal sees its own workspace, and only it. */
    const ownContract = JSON.parse((await ask(native.port, NATIVE_CONTRACT, [`nv_account=${live}`])).text);
    const otherContract = JSON.parse((await ask(native.port, NATIVE_CONTRACT, [`nv_account=${otherLive}`])).text);
    assert.equal(ownContract.workspace.id, first.workspace);
    assert.equal(otherContract.workspace.id, second.workspace);

    /* The native read writes nothing: a session last seen long ago stays so, until the reference notes it. */
    const seenAt = async () => (await owner.query('SELECT last_seen_at FROM nv_account_sessions WHERE session_hash = $1', [identity.accountSessionHash(stale)])).rows[0].last_seen_at.getTime();
    const before = await seenAt();
    const nativeStale = await ask(native.port, NATIVE_CONTRACT, [`nv_account=${stale}`]);
    assert.equal(await seenAt(), before, 'the native read wrote the session row');
    const referenceStale = await ask(referencePort, CONTRACT, [`nv_account=${stale}`]);
    assert.deepEqual(comparable(nativeStale), comparable(referenceStale), 'native and reference differ on a session last seen long ago');
    assert(await seenAt() > before, 'the reference no longer notes when a session was last seen');
    results.push({ name: 'a session last seen long ago', status: nativeStale.status, code: 'contract' });

    /* A revocation: both refuse the next request once a principal is suspended or signed out everywhere. */
    await compare('a session before its principal is suspended', [`nv_account=${suspended}`]);
    await compare('a session before its principal signs out everywhere', [`nv_account=${signedOut}`]);
    await owner.query(`UPDATE nv_identity_principals SET status = 'suspended', status_changed_at = now() WHERE principal_id = $1::uuid`, [suspendedAccount.principal]);
    await owner.query('UPDATE nv_identity_principals SET session_epoch = session_epoch + 1 WHERE principal_id = $1::uuid', [signedOutAccount.principal]);
    const afterSuspension = await compare('a session after its principal is suspended', [`nv_account=${suspended}`]);
    const afterSignOut = await compare('a session after its principal signs out everywhere', [`nv_account=${signedOut}`]);
    assert.equal(afterSuspension.status, 401);
    assert.equal(afterSignOut.status, 401);

    assert(!tail().includes(readerSecret), 'the control plane logged its database credential');
    const statuses = results.reduce((counts, { status }) => ({ ...counts, [status]: (counts[status] || 0) + 1 }), {});
    console.log(JSON.stringify({ differential: 'authority', cases: results.length, statuses, results }));
  } finally {
    for (const stop of stops.reverse()) await Promise.resolve().then(stop).catch(() => {});
    if (owner) await owner.end().catch(() => {});
    await onAdmin(async admin => {
      await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`).catch(() => {});
      for (const role of [READER, RUNTIME, OWNER]) await admin.query(`DROP ROLE IF EXISTS ${role}`).catch(() => {});
    });
  }
}

main().then(() => process.exit(0), error => {
  console.error(error);
  process.exit(1);
});
