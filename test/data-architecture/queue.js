'use strict';
/*
 * The scan queue the release already has, driven as a queue.
 *
 *   node test/data-architecture/queue.js nv_da_small
 *
 * Jobs are requested through the store, then claimed and finished by several
 * workers, each a store of its own with the server's three-connection pool. A
 * job handed to two workers would be counted.
 */
const { Pool } = require('pg');
const { urlFor, sha256, sha1, elapsed } = require('./local');
const { DATABASE_BUDGETS } = require('../../apps/api/src/platform/persistence/database-pool.ts');
const { ExposureStore, EXPOSURE_CONFIG_VERSION } = require('../../apps/api/src/modules/quasar/index.ts');

(async () => {
  const database = process.argv[2];
  const jobs = 3000;
  console.log(`${database}: ${jobs} jobs a level\nworkers  requested/s  finished/s  claim p50  claim p99  claimed twice`);
  for (const workers of [1, 3, 6, 12]) {
    const run = `q${workers}-${Date.now()}`;
    const now = Date.now();
    const mine = new Set();
    const seeding = new Pool({ connectionString: urlFor(database), max: 8 });
    const seeder = new ExposureStore({ pool: seeding });
    let started = process.hrtime.bigint();
    await Promise.all(Array.from({ length: 8 }, async (_, lane) => {
      for (let i = lane; i < jobs; i += 8) {
        const requested = await seeder.requestScan({ scope: { provider: 'github', authority: 'github.com', owner: 'queue', repo: `${run}-${i}` }, identityKey: sha256(run), requestedBy: 'queue',
          refName: 'refs/heads/main', commitSha: sha1(`${run}${i}`), rulesVersion: 1, engineVersion: 1, fingerprintKeyVersion: 1, configVersion: EXPOSURE_CONFIG_VERSION,
          idempotencyKey: `idem-${String(i).padStart(8, '0')}`, now });
        mine.add(requested.scan.scanId);
      }
    }));
    const requestedPerSecond = Math.round(jobs / (elapsed(started) / 1000));
    await seeding.end();
    const pools = Array.from({ length: workers }, () => new Pool({ connectionString: urlFor(database), ...DATABASE_BUDGETS }));
    const claims = new Map();
    const waits = [];
    started = process.hrtime.bigint();
    await Promise.all(pools.map(async pool => {
      const store = new ExposureStore({ pool });
      for (;;) {
        const asked = process.hrtime.bigint();
        const held = await store.claimScan({ now: now + 1000 });
        if (!held) break;
        waits.push(elapsed(asked));
        claims.set(held.scan.scanId, (claims.get(held.scan.scanId) || 0) + 1);
        await store.finalizeScan({ scanId: held.scan.scanId, claimOwner: held.claimOwner, state: 'complete', coverage: 'complete', now: now + 2000 });
      }
    }));
    const finishedPerSecond = Math.round(claims.size / (elapsed(started) / 1000));
    await Promise.all(pools.map(pool => pool.end()));
    waits.sort((a, b) => a - b);
    const missed = [...mine].filter(id => !claims.has(id)).length;
    if (missed) throw new Error(`${missed} requested jobs were never handed out`);
    console.log(`${String(workers).padStart(7)} ${String(requestedPerSecond).padStart(12)} ${String(finishedPerSecond).padStart(11)} ${`${waits[Math.floor(waits.length / 2)].toFixed(1)} ms`.padStart(10)}`
      + ` ${`${waits[Math.floor(waits.length * 0.99)].toFixed(1)} ms`.padStart(10)} ${String([...claims.values()].filter(n => n > 1).length).padStart(14)}`);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
