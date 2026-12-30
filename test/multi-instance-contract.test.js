'use strict';

/*
 * The property the whole foundation plan exists for, asserted the only way it
 * can honestly be asserted: two processes, one database, one set of keys.
 *
 * Everything else in this branch is proved against a fake database or a source
 * assertion. Those catch the mistakes they were written for, but none of them
 * can tell you whether a guard actually holds when the second process is real
 * -- which is the exact claim being made. A limit that is N per instance and a
 * grant that can be spent once per instance both pass every unit test in the
 * repository.
 *
 * It refuses rather than skips when there is no server, for the same reason
 * the migration gate does: a gate that quietly passes when its dependency is
 * missing is the same as not having the gate.
 */

const { serverEntry } = require('./helpers/server-entry');
const assert = require('assert');
const crypto = require('crypto');
const path = require('path');
const { spawn } = require('child_process');
const { Client } = require('pg');
const { loadMigrations, runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { SingleUseStore } = require('../apps/api/src/platform/rate-limit/single-use-store.ts');
const { RateLimitStore } = require('../apps/api/src/platform/rate-limit/rate-limit-store.ts');
const { accountSettings } = require('./helpers/account-settings');
const { freePort } = require('./helpers/free-port');

const root = path.resolve(__dirname, '..');
const ADMIN_URL = String(process.env.NV_TEST_DATABASE_URL || '').trim();
if (!ADMIN_URL) {
  throw new Error(
    'NV_TEST_DATABASE_URL is required: this gate proves the multi-instance properties against a real PostgreSQL server'
  );
}

/* One secret for both, as two instances of one deployment have: what a request is counted as is a digest under it. */
const SECRET = crypto.randomBytes(40).toString('hex');
const scratch = `nvx_multi_instance_${crypto.randomBytes(6).toString('hex')}`;

function urlFor(databaseName) {
  const url = new URL(ADMIN_URL);
  url.pathname = `/${databaseName}`;
  return url.toString();
}

async function withClient(connectionString, run) {
  const client = new Client({ connectionString });
  await client.connect();
  try { return await run(client); } finally { await client.end(); }
}

function startInstance(port, databaseUrl) {
  const child = spawn(process.execPath, [serverEntry()], {
    cwd: root,
    /*
     * The test server is a container on the same host, not a hosted database,
     * and it speaks no TLS. Production refuses to disable it without the flag
     * the settings carry (normalizeDatabaseUrl in platform/config/config.ts).
     */
    env: { ...process.env, ...accountSettings({ port, databaseUrl: `${databaseUrl}${databaseUrl.includes('?') ? '&' : '?'}sslmode=disable` }), SESSION_SECRET: SECRET },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  child.logs = '';
  child.stdout.on('data', chunk => { child.logs += chunk.toString(); });
  child.stderr.on('data', chunk => { child.logs += chunk.toString(); });
  return child;
}

async function waitReady(child, port) {
  const deadline = Date.now() + 25_000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`instance on ${port} exited early\n${child.logs}`);
    try {
      const response = await fetch(`http://127.0.0.1:${port}/healthz`);
      if (response.body) await response.body.cancel();
      if (response.ok) return;
    } catch { /* not listening yet */ }
    if (Date.now() > deadline) throw new Error(`instance on ${port} never became ready\n${child.logs}`);
    await new Promise(resolve => setTimeout(resolve, 150));
  }
}

const portA = freePort();
const portB = freePort();
let instanceA = null;
let instanceB = null;

(async () => {
  await withClient(ADMIN_URL, client => client.query(`CREATE DATABASE ${scratch}`));
  const databaseUrl = urlFor(scratch);

  try {
    /* The schema the instances will share. */
    await withClient(databaseUrl, client =>
      runMigrations(client, { directory: path.join(root, 'db', 'migrations') }));

    /*
     * A single-use grant is spent once, across connections. Two stores on two
     * pools is the smallest honest model of two processes: nothing is shared
     * between them but the table.
     */
    {
      const poolA = new Client({ connectionString: databaseUrl });
      const poolB = new Client({ connectionString: databaseUrl });
      await poolA.connect(); await poolB.connect();
      try {
        const storeA = new SingleUseStore({ pool: poolA });
        const storeB = new SingleUseStore({ pool: poolB });
        const claim = { kind: 'account-token', key: `token-${crypto.randomUUID()}`, expiresAt: Date.now() + 300_000 };

        assert.strictEqual(await storeA.consumeOnce(claim), true, 'the first connection claims the grant');
        assert.strictEqual(
          await storeB.consumeOnce(claim), false,
          'a second connection must be refused: this is the property a per-process Map cannot hold'
        );

        /* And simultaneously, which is the case a sequential test cannot see. */
        const contended = { kind: 'account-token', key: `token-${crypto.randomUUID()}`, expiresAt: Date.now() + 300_000 };
        const raced = await Promise.all([storeA.consumeOnce(contended), storeB.consumeOnce(contended)]);
        assert.strictEqual(
          raced.filter(Boolean).length, 1,
          'exactly one of two simultaneous connections may claim one grant'
        );

      } finally {
        await poolA.end(); await poolB.end();
      }
    }

    /* A limit of N is N across connections rather than N for each. */
    {
      const poolA = new Client({ connectionString: databaseUrl });
      const poolB = new Client({ connectionString: databaseUrl });
      await poolA.connect(); await poolB.connect();
      try {
        const storeA = new RateLimitStore({ pool: poolA });
        const storeB = new RateLimitStore({ pool: poolB });
        const key = `caller-${crypto.randomUUID()}`;
        const shared = { namespace: 'api', key, windowMs: 60_000, limit: 10, inclusiveReset: false };

        let allowed = 0;
        for (let i = 0; i < 20; i += 1) {
          const verdict = await (i % 2 === 0 ? storeA : storeB).count(shared);
          if (verdict.allowed) allowed += 1;
        }
        assert.strictEqual(
          allowed, 10,
          'two connections share one ceiling; per-process counters would have allowed twenty'
        );
      } finally {
        await poolA.end(); await poolB.end();
      }
    }

    /*
     * Now the same claim through two real servers. An anonymous request is
     * counted as the network it came from, and both instances see the same one.
     */
    instanceA = startInstance(portA, databaseUrl);
    instanceB = startInstance(portB, databaseUrl);
    await Promise.all([waitReady(instanceA, portA), waitReady(instanceB, portB)]);

    {
      let refusedBy = null;
      let sent = 0;
      /* Generous: the ceiling is 300, and a per-process pair would need 600. */
      for (let i = 0; i < 420 && refusedBy === null; i += 1) {
        const port = i % 2 === 0 ? portA : portB;
        const response = await fetch(`http://127.0.0.1:${port}/api/account`);
        if (response.body) await response.body.cancel();
        sent += 1;
        if (response.status === 429) refusedBy = port;
      }
      assert.notStrictEqual(
        refusedBy, null,
        'neither instance ever refused: the limit is still being counted per process'
      );
      assert(
        sent <= 340,
        `the shared ceiling of 300 was reached after ${sent} requests split across two instances; `
        + 'a per-process count would not have refused before 600'
      );
    }

    console.log('multi-instance contract tests passed (two processes, one database)');
  } finally {
    if (instanceA) instanceA.kill('SIGTERM');
    if (instanceB) instanceB.kill('SIGTERM');
    await new Promise(resolve => setTimeout(resolve, 500));
    await withClient(ADMIN_URL, client =>
      client.query(`DROP DATABASE IF EXISTS ${scratch} WITH (FORCE)`)).catch(() => {});
  }
})().catch(error => {
  if (instanceA) instanceA.kill('SIGTERM');
  if (instanceB) instanceB.kill('SIGTERM');
  console.error(error && error.stack || error);
  process.exitCode = 1;
});
