'use strict';
/*
 * What one server instance's pool of three connections carries.
 *
 *   node test/data-architecture/pool.js nv_da_small [seconds a level]
 *
 * The pool is opened with the server's own budgets. An ordinary request is
 * what a signed-in request does in the database before its own work: read
 * the session, count against the rate limit, and one small read. A heavy
 * request is the Overview of the large tenant. Each level runs a fixed number
 * of clients, each sending its next request as soon as the last one answers.
 */
const { Pool } = require('pg');
const { urlFor, sha256, md5, identityOf, elapsed } = require('./local');
const { DATABASE_BUDGETS } = require('../../apps/api/src/platform/persistence/database-pool.ts');
const { CodeAuditHistory } = require('../../apps/api/src/modules/uranus/index.ts').auditHistory;

const [database, secondsText] = process.argv.slice(2);
const seconds = Number(secondsText || 5);

async function level(pool, history, clients, heavyEvery) {
  const waits = { ordinary: [], heavy: [] };
  const errors = {};
  const until = Date.now() + seconds * 1000;
  let sent = 0;
  async function ordinary(i) {
    const tenant = 41 + (i % 50);
    await pool.query('SELECT data FROM nv_sessions WHERE sid=$1', [md5(`sid${tenant}-${1 + (i % 20)}`)]);
    await pool.query(`INSERT INTO nv_rate_limit_buckets (bucket_namespace, bucket_key, window_started_at, request_count) VALUES ($1, $2, now(), 1)
      ON CONFLICT (bucket_namespace, bucket_key) DO UPDATE SET request_count = nv_rate_limit_buckets.request_count + 1`, ['api', sha256(`bucket-${i % 500}`)]);
    await history.list({ scope: { provider: 'github', authority: 'github.com', owner: `org-${tenant}`, repo: `api-${tenant}` }, identityKey: identityOf(tenant), ref: 'main' });
  }
  async function heavy() {
    const workspace = { provider: 'github', authority: 'github.com', identityKey: identityOf(0) };
    await history.workspace(workspace);
    await history.workspaceFindings(workspace);
  }
  await Promise.all(Array.from({ length: clients }, async (_, client) => {
    while (Date.now() < until) {
      const i = (sent += 1);
      const kind = heavyEvery && i % heavyEvery === 0 ? 'heavy' : 'ordinary';
      const started = process.hrtime.bigint();
      try { await (kind === 'heavy' ? heavy() : ordinary(i + client)); waits[kind].push(elapsed(started)); }
      catch (error) { const key = String(error.code || error.message).slice(0, 60); errors[key] = (errors[key] || 0) + 1; }
    }
  }));
  const at = (list, q) => (list.length ? Math.round([...list].sort((a, b) => a - b)[Math.min(list.length - 1, Math.floor(list.length * q))] * 10) / 10 : null);
  const cell = value => String(value === null ? '-' : value).padStart(8);
  console.log(`${String(clients).padStart(7)} ${(heavyEvery ? `1 in ${heavyEvery}` : 'none').padStart(8)} ${cell(Math.round(waits.ordinary.length / seconds))} ${cell(at(waits.ordinary, 0.5))} ${cell(at(waits.ordinary, 0.95))} ${cell(at(waits.ordinary, 0.99))}`
    + ` ${cell(at(waits.heavy, 0.5))} ${cell(at(waits.heavy, 0.95))}  ${Object.keys(errors).length ? JSON.stringify(errors) : ''}`);
}

(async () => {
  const pool = new Pool({ connectionString: urlFor(database), ...DATABASE_BUDGETS });
  pool.on('error', () => {});
  const history = new CodeAuditHistory({ pool });
  console.log(`${database}: a pool of ${DATABASE_BUDGETS.max}, ${seconds} s a level; times in ms\nclients    heavy  ord./s  ord.p50  ord.p95  ord.p99 heavy.p50 heavy.p95`);
  for (const [clients, heavyEvery] of [[1, 0], [3, 0], [12, 0], [48, 0], [192, 0], [3, 20], [12, 20], [48, 20], [192, 20], [48, 5], [192, 5]]) await level(pool, history, clients, heavyEvery);
  await pool.query('DELETE FROM nv_rate_limit_buckets');
  await pool.end();
})().catch(error => { console.error(error); process.exitCode = 1; });
