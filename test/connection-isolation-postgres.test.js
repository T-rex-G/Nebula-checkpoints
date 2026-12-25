'use strict';

/*
 * A connection whose transaction could not be shown to have ended is never
 * handed to the next request -- proven against a real PostgreSQL, through a
 * relay that stalls the network the way a real one does (stalling-proxy.js).
 *
 * The driver's query_timeout rejects a stalled query on the client while the
 * server is still inside the transaction; a ROLLBACK queued behind it is
 * rejected the same way and is never sent. A store that swallowed that and
 * gave the connection back would hand the next request, on the same server
 * session: the open transaction, its row locks, its uncommitted writes, and
 * the principal row-level security reads (nv.request_principal) -- and that
 * request's own COMMIT would commit the work its owner was told had failed.
 *
 *   1. Governance's and the alpha's transactions: a stalled body, then the
 *      next request takes the pool's only connection.
 *   2. The identity directory's transaction: BEGIN itself stalls.
 *   3. Row-level security: a request that names no principal still sees
 *      nobody's workspace, never the failed request's.
 *   4. The migrations' connection: a failed migration whose ROLLBACK stalls
 *      leaves no session-level advisory lock held by a pooled connection, and
 *      a setting a migration leaves on its session reaches no request.
 *
 * Every principal, workspace and row here is synthetic.
 */

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Pool } = require('pg');
const { disposableDatabase } = require('./helpers/disposable-database');
const { stallingProxy } = require('./helpers/stalling-proxy');
const { serverModule } = require('./helpers/server-module');
const { loadMigrations, runMigrations, verifyMigrations } = serverModule('apps/api/src/platform/persistence/migrations.ts');
const { createDatabaseLifecycle } = serverModule('apps/api/src/platform/persistence/database-lifecycle.ts');
const { GovernanceStore } = serverModule('apps/api/src/modules/kepler/index.ts');
const { AlphaAccessStore, createIdentityDirectory } = serverModule('apps/api/src/modules/identity-access/index.ts');

const DIRECTORY = path.join(__dirname, '..', 'db', 'migrations');
const QUERY_TIMEOUT_MS = 400;
const TENANT_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const TENANT_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const WORKSPACE_A = 'aaaaaaaa-0000-4000-8000-00000000000a';

/* What the pools report when they close a connection rather than keep it. */
const discards = [];
const log = console.log;
console.log = (...args) => {
  try {
    const record = JSON.parse(String(args[0]));
    if (record && record.event === 'database-connection-discarded') { discards.push(record); return; }
  } catch { /* not a record */ }
  log(...args);
};

/*
 * Every scenario runs to its end and says what it saw, so one run shows the
 * whole of what a regression would break; the run fails if any check did.
 */
const failures = [];
function check(passed, message, seen) {
  if (passed) return;
  failures.push(`${message} (saw ${JSON.stringify(seen)})`);
}

/* One pool connection through the relay, so the next request must take the same one unless it was closed. */
const onePool = (url, extra = {}) => {
  const pool = new Pool({ connectionString: url, max: 1, query_timeout: QUERY_TIMEOUT_MS, connectionTimeoutMillis: 5000, ...extra });
  /* As database-pool.ts does: a socket lost between statements is reported, not an unhandled error. */
  pool.on('error', () => {});
  pool.on('connect', client => client.on('error', () => {}));
  return pool;
};

/* What the next request finds on the connection it is given. */
async function nextRequest(pool) {
  const client = await pool.connect();
  try {
    const row = (await client.query(
      `SELECT pg_backend_pid() AS pid, nv_request_principal()::text AS principal,
              pg_current_xact_id_if_assigned() IS NOT NULL AS writing`
    )).rows[0];
    return { pid: row.pid, principal: row.principal, writing: row.writing, status: client.getTransactionStatus() };
  } finally {
    client.release();
  }
}

async function probeRows(admin) {
  return Number((await admin.query('SELECT count(*)::int AS n FROM a4_probe')).rows[0].n);
}

/* Whether the server lets go, within a few seconds, of what a closed connection held. */
async function eventually(condition) {
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    if (await condition()) return true;
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  return false;
}

/*
 * A transaction run by the given store's own helper: it acts for tenant A,
 * writes, then the network stalls. Answers the server session it ran on.
 */
async function strandedTransaction(proxy, runInTransaction) {
  let pid = null;
  await assert.rejects(runInTransaction(async client => {
    pid = (await client.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
    await client.query("SELECT set_config('nv.request_principal', $1, true)", [TENANT_A]);
    await client.query('INSERT INTO a4_probe(tenant) VALUES ($1)', ['tenant-a']);
    proxy.stallOn('a4-stall');
    await client.query("SELECT 'a4-stall'");
  }));
  assert.ok(pid, 'the transaction ran on a connection');
  return pid;
}

async function main() {
  const database = await disposableDatabase('a4_isolation');
  const admin = await database.client();
  const runtimeRole = `nv_a4_${crypto.randomBytes(5).toString('hex')}`;
  const runtimePassword = crypto.randomBytes(18).toString('hex');
  const proxy = await stallingProxy(database.url);
  const scratch = [];
  const pools = [];
  try {
    await runMigrations(admin, { directory: DIRECTORY, logger: { info() {} } });
    await admin.query('CREATE TABLE a4_probe(tenant text NOT NULL)');
    await admin.query('INSERT INTO nv_identity_principals(principal_id) VALUES ($1),($2)', [TENANT_A, TENANT_B]);
    await admin.query(`INSERT INTO nv_account_workspaces(workspace_id,kind,owner_principal_id) VALUES ($1,'personal',$2)`, [WORKSPACE_A, TENANT_A]);
    await admin.query(`CREATE ROLE ${runtimeRole} LOGIN PASSWORD '${runtimePassword}'`);
    await admin.query(`GRANT SELECT ON nv_account_workspaces, nv_account_workspace_members TO ${runtimeRole}`);
    await admin.query(`GRANT SELECT, INSERT ON a4_probe TO ${runtimeRole}`);

    /* 1. Governance's and the alpha's transactions. */
    for (const [name, open] of [
      ['governance', pool => { const store = new GovernanceStore(pool, { secret: 's'.repeat(40) }); return work => store.transaction(work); }],
      ['alpha access', pool => { const store = new AlphaAccessStore({ pool, pepper: 'p'.repeat(40) }); return work => store.withTransaction(work); }]
    ]) {
      await admin.query('TRUNCATE a4_probe');
      const pool = onePool(proxy.url);
      pools.push(pool);
      const run = open(pool);
      const before = discards.length;
      const stranded = await strandedTransaction(proxy, run);
      proxy.heal();
      const next = await nextRequest(pool);
      check(next.pid !== stranded, `${name}: the next request must not be given the session whose ROLLBACK never ran`, { stranded, next: next.pid });
      check(next.principal === null, `${name}: the next request must not act for the failed request's principal`, next.principal);
      check(next.writing === false, `${name}: the next request must not be inside the failed request's transaction`, next.writing);
      check(next.status === 'I', `${name}: the connection handed out is idle`, next.status);
      /* The next request's own transaction commits only its own work. */
      await run(async client => { await client.query('SELECT 1'); });
      const ended = await eventually(async () => (await admin.query('SELECT count(*)::int AS n FROM pg_stat_activity WHERE pid=$1', [stranded])).rows[0].n === 0);
      check(ended, `${name}: the stranded session ends`, { stranded });
      const committed = await probeRows(admin);
      check(committed === 0, `${name}: a write its owner was told failed is never committed by a later request`, { committedRows: committed });
      check(discards.slice(before).some(record => record.reason === 'rollback-failed'), `${name}: the discarded connection is reported`, discards.slice(before));
    }

    /* 2. The identity directory: BEGIN itself stalls. */
    {
      const pool = onePool(proxy.url);
      pools.push(pool);
      const directory = createIdentityDirectory({ pool: () => pool });
      const stranded = (await pool.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
      proxy.stallOn('BEGIN');
      await assert.rejects(directory.setPrincipalStatus({ principalId: TENANT_A, status: 'suspended', actor: 'fixture-operator', reason: 'stalled network in the fixture' }));
      proxy.heal();
      const next = await nextRequest(pool);
      check(next.pid !== stranded, 'identity directory: a connection whose BEGIN was never answered is not reused', { stranded, next: next.pid });
      check(next.status === 'I', 'identity directory: the next request is not inside a transaction it never began', next.status);
      const status = (await admin.query('SELECT status FROM nv_identity_principals WHERE principal_id=$1', [TENANT_A])).rows[0].status;
      check(status === 'active', 'identity directory: the stalled change was not applied', status);
    }

    /* 3. Row-level security as a role it applies to: unset, the principal is nobody. */
    {
      await admin.query('TRUNCATE a4_probe');
      const url = new URL(proxy.url);
      url.username = runtimeRole;
      url.password = runtimePassword;
      const pool = onePool(url.toString());
      pools.push(pool);
      const store = new GovernanceStore(pool, { secret: 's'.repeat(40) });
      await strandedTransaction(proxy, work => store.transaction(work));
      proxy.heal();
      const seen = await pool.query('SELECT workspace_id FROM nv_account_workspaces');
      check(seen.rows.length === 0, 'row-level security: a read that names no principal sees no workspace, never the failed request\'s tenant', seen.rows);
    }

    /* 4. The migrations' connection: a failed migration whose ROLLBACK stalls. */
    {
      const broken = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-a4-migrations-'));
      scratch.push(broken);
      for (const file of fs.readdirSync(DIRECTORY).filter(name => name.endsWith('.sql'))) fs.copyFileSync(path.join(DIRECTORY, file), path.join(broken, file));
      fs.writeFileSync(path.join(broken, '999_a4_broken.sql'), 'CREATE TABLE a4_half_made(x int);\nSELECT 1/0;\n');
      const pool = onePool(proxy.url);
      pools.push(pool);
      const lifecycle = createDatabaseLifecycle({
        databaseUrl: proxy.url, migrationMode: 'apply', migrationsDirectory: broken, productName: 'A4 fixture',
        eventRetentionDays: 30, sessionRetentionDays: 30,
        openPool: () => pool,
        migrations: { load: loadMigrations, run: runMigrations, verify: verifyMigrations }
      });
      proxy.stallOn('ROLLBACK');
      const ready = await lifecycle.ready().catch(() => false);
      check(ready === false, 'migrations: a failed migration does not make the store ready', ready);
      proxy.heal();
      const advisory = async () => (await admin.query(
        `SELECT count(*)::int AS n FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
          WHERE l.locktype='advisory' AND l.granted AND a.datname=current_database()`
      )).rows[0].n;
      const released = await eventually(async () => await advisory() === 0);
      check(released, 'migrations: no pooled connection keeps the migrations\' session-level advisory lock', { heldAdvisoryLocks: await advisory() });
      const next = await nextRequest(pool);
      check(next.status === 'I', 'migrations: the next request is given an idle connection', next.status);
      const halfMade = (await admin.query("SELECT to_regclass('a4_half_made') AS t")).rows[0].t;
      check(halfMade === null, 'migrations: the failed migration left nothing behind', halfMade);

      /* A migration that succeeds and sets something for its session: no request is given that session. */
      fs.rmSync(path.join(broken, '999_a4_broken.sql'));
      fs.writeFileSync(path.join(broken, '999_a4_session.sql'), "SET nv.a4_marker = 'migration-session';\nCREATE TABLE a4_made(x int);\n");
      /* This one is to succeed, so it has as long as a server gives a question: a disk that is slow for a moment is no failure. */
      const applied = onePool(proxy.url, { query_timeout: 12_000 });
      pools.push(applied);
      const succeeded = createDatabaseLifecycle({
        databaseUrl: proxy.url, migrationMode: 'apply', migrationsDirectory: broken, productName: 'A4 fixture',
        eventRetentionDays: 30, sessionRetentionDays: 30,
        openPool: () => applied,
        migrations: { load: loadMigrations, run: runMigrations, verify: verifyMigrations }
      });
      /* A lock an earlier failed migration left on a pooled session would stall this one. */
      const readied = await succeeded.ready().then(value => value === true, error => String(error && error.message));
      check(readied === true, 'migrations: a migration after a failed one runs and makes the store ready', readied);
      if (readied === true) {
        const handed = await applied.connect();
        try {
          const marker = (await handed.query("SELECT current_setting('nv.a4_marker', true) AS m")).rows[0].m;
          check(!marker, 'migrations: a setting a migration left on its session never reaches a request', marker);
        } finally {
          handed.release();
        }
      }
    }
  } finally {
    for (const pool of pools) await pool.end().catch(() => {});
    await proxy.close();
    await admin.end().catch(() => {});
    await database.drop();
    for (const directory of scratch) fs.rmSync(directory, { recursive: true, force: true });
    await dropRole(runtimeRole);
    console.log = log;
  }
}

async function dropRole(role) {
  const { Client } = require('pg');
  const admin = new Client({ connectionString: process.env.NV_TEST_DATABASE_URL });
  await admin.connect();
  try { await admin.query(`DROP ROLE IF EXISTS ${role}`); } finally { await admin.end(); }
}

main().then(() => {
  if (failures.length) throw new Error(`connection isolation failed ${failures.length} check(s):\n  - ${failures.join('\n  - ')}`);
  console.log('connection isolation (postgres): stranded transactions are discarded, never inherited');
}).catch(error => {
  console.error(error);
  process.exitCode = 1;
});

