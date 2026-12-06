'use strict';
/*
 * The release's own reads, timed against a synthetic workspace.
 *
 *   node test/data-architecture/measure.js nv_da_small [runs]
 *
 * Each read is the store method or the statement the server runs, through a
 * pool opened with the server's budgets. A read is run once to warm the
 * cache and then timed; the statement it spent longest in is read from the
 * server's statistics, with the rows it returned and the blocks it touched.
 * Reads across a tenant are taken for the large tenant and for a small one.
 */
const { Pool } = require('pg');
const { urlFor, md5, identityOf, median, elapsed, statementStatistics } = require('./local');
const { DATABASE_BUDGETS } = require('../../apps/api/src/platform/persistence/database-pool.ts');
const { CodeAuditHistory } = require('../../apps/api/src/modules/uranus/index.ts').auditHistory;
const { ExposureStore } = require('../../apps/api/src/modules/quasar/index.ts');

const [database, runsText] = process.argv.slice(2);
const runs = Number(runsText || 7);

(async () => {
  const pool = new Pool({ connectionString: urlFor(database), ...DATABASE_BUDGETS });
  const stats = new Pool({ connectionString: urlFor(database), max: 1 });
  await statementStatistics(stats);
  const history = new CodeAuditHistory({ pool });
  const exposure = new ExposureStore({ pool });
  const tenants = { large: { identity: identityOf(0), owner: 'org-0', repo: 'api-1' } };
  const small = (await stats.query(`SELECT owner_login, repo_name, identity_key FROM nv_code_audits WHERE owner_login NOT IN ('org-0', 'seedorg') ORDER BY owner_login DESC LIMIT 1`)).rows[0];
  if (small) tenants.small = { identity: small.identity_key, owner: small.owner_login, repo: small.repo_name };

  const reads = [];
  for (const [name, t] of Object.entries(tenants)) {
    const scope = { provider: 'github', authority: 'github.com', owner: t.owner, repo: t.repo };
    const workspace = { provider: 'github', authority: 'github.com', identityKey: t.identity };
    reads.push(
      [`audit: the Overview (${name} tenant)`, () => history.workspace(workspace)],
      [`audit: the findings inbox (${name} tenant)`, () => history.workspaceFindings(workspace)],
      [`audit: one repository's list (${name})`, () => history.list({ scope, identityKey: t.identity, ref: 'main' })],
      [`audit: one repository's latest (${name})`, () => history.latest({ scope, identityKey: t.identity, ref: 'main' })],
      [`exposure: the Overview's summary (${name} tenant)`, () => exposure.workspaceSummary(workspace)],
      [`exposure: the workspace's findings (${name} tenant)`, () => exposure.workspaceFindings(workspace)],
      [`exposure: one repository's page (${name})`, () => exposure.listFindingsPage({ scope, identityKey: t.identity, currentGeneration: true, limit: 50 })],
      [`exposure: one repository's scans (${name})`, () => exposure.listScans({ scope, identityKey: t.identity })],
      /* The statements of pulsar/http/live-event-routes.ts and posture/persistence/recovery-points.ts, as they are sent. */
      [`events: a page of 200 for one repository (${name})`, () => pool.query(
        `SELECT event_id,event_type,action,actor,target_type,target_id,ref,before_sha,after_sha,severity,risk_score,reasons,summary,paths,metadata,delivery_id,created_at
           FROM nv_intelligence_events WHERE provider=$1 AND lower(owner)=lower($2) AND lower(repo)=lower($3) AND identity_key=$4 ORDER BY date_trunc('milliseconds', created_at) DESC, event_id DESC LIMIT $5`,
        ['github', t.owner, t.repo, t.identity, 201])],
      [`recovery: an identity's points (${name} tenant)`, () => pool.query(
        `SELECT owner, repo, max(created_at) AS latest, count(*) AS points FROM nv_recovery_snapshots WHERE provider=$1 AND identity_key=$2 GROUP BY owner, repo ORDER BY max(created_at) DESC LIMIT 500`,
        ['github', t.identity])]
    );
  }
  reads.push(['session: by its id', () => pool.query('SELECT data FROM nv_sessions WHERE sid=$1', [md5('sid1-3')])]);

  console.log(`${database}, ${runs} runs each\n${'median'.padStart(9)} ${'slowest'.padStart(9)}  read${' '.repeat(52)}its longest statement`);
  for (const [name, run] of reads) {
    await run();
    await stats.query('SELECT pg_stat_statements_reset()');
    const times = [];
    for (let i = 0; i < runs; i += 1) { const started = process.hrtime.bigint(); await run(); times.push(elapsed(started)); }
    const top = (await stats.query(`
      SELECT (calls / $1::float)::numeric(6,1) AS calls, round((total_exec_time / calls)::numeric, 2) AS ms, (rows / calls)::int AS rows, ((shared_blks_hit + shared_blks_read) / calls)::int AS blocks
      FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND query !~* 'pg_stat_statements' ORDER BY total_exec_time DESC LIMIT 1`, [runs])).rows[0];
    console.log(`${`${median(times)} ms`.padStart(9)} ${`${Math.round(Math.max(...times) * 100) / 100} ms`.padStart(9)}  ${name.padEnd(55)} ${top ? `${top.ms} ms, ${top.rows} rows, ${top.blocks} blocks` : ''}`);
  }
  await pool.end(); await stats.end();
})().catch(error => { console.error(error); process.exitCode = 1; });
