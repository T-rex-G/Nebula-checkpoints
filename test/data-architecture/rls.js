'use strict';
/*
 * What tenant isolation enforced by the database costs, and what it stops.
 *
 *   node test/data-architecture/rls.js nv_da_small
 *
 * On a copy of a synthetic workspace: a runtime role that owns nothing;
 * row-level security on the audit tables, keyed by a setting the connection
 * carries; the same store methods timed with and without it; and what a
 * statement with no tenant predicate at all can read in each case.
 */
const { Pool } = require('pg');
const { adminUrl, urlFor, withClient, copy, drop, identityOf, median, elapsed } = require('./local');
const { CodeAuditHistory } = require('../../apps/api/src/modules/uranus/index.ts').auditHistory;

const source = process.argv[2];
const DATABASE = 'nv_da_rls';
const RUNTIME = 'nv_da_runtime';
const LARGE = identityOf(0);
const SMALL = identityOf(77);

async function timings(label, identityKey, carriesTenant) {
  const pool = new Pool({ connectionString: urlFor(DATABASE, RUNTIME), max: 3, options: `-c jit=off${carriesTenant ? ` -c app.identity_key=${identityKey}` : ''}` });
  const history = new CodeAuditHistory({ pool });
  const workspace = { provider: 'github', authority: 'github.com', identityKey };
  const scope = identityKey === LARGE ? { provider: 'github', authority: 'github.com', owner: 'org-0', repo: 'api-1' } : { provider: 'github', authority: 'github.com', owner: 'org-77', repo: 'api-77' };
  const cells = [];
  for (const run of [() => history.workspace(workspace), () => history.workspaceFindings(workspace), () => history.list({ scope, identityKey, ref: 'main' })]) {
    await run();
    const times = [];
    for (let i = 0; i < 15; i += 1) { const started = process.hrtime.bigint(); await run(); times.push(elapsed(started)); }
    cells.push(`${median(times)} ms`.padStart(11));
  }
  const visible = Number((await pool.query('SELECT count(*)::int AS n FROM nv_code_audits')).rows[0].n);
  console.log(`${label.padEnd(34)} ${cells.join(' ')} ${visible.toLocaleString('en').padStart(22)}`);
  await pool.end();
}

(async () => {
  await copy(source, DATABASE);
  try {
    await withClient(adminUrl().toString(), admin => admin.query(`DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='${RUNTIME}') THEN CREATE ROLE ${RUNTIME} LOGIN; END IF; END $$`));
    await withClient(urlFor(DATABASE), async owner => {
      await owner.query(`GRANT USAGE ON SCHEMA public TO ${RUNTIME}`);
      await owner.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${RUNTIME}`);
    });
    console.log(`${' '.repeat(34)} ${'Overview'.padStart(11)} ${'inbox'.padStart(11)} ${'one list'.padStart(11)} ${'audits it can read'.padStart(22)}`);
    await timings('without, 200 repositories', LARGE, false);
    await timings('without, 5 repositories', SMALL, false);
    await withClient(urlFor(DATABASE), async owner => {
      for (const table of ['nv_code_audits', 'nv_code_audit_resolutions']) {
        await owner.query(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`);
        await owner.query(`CREATE POLICY tenant ON ${table} USING (identity_key = current_setting('app.identity_key', true)) WITH CHECK (identity_key = current_setting('app.identity_key', true))`);
      }
      /* The children carry no owner of their own: their policy has to go through the parent. */
      for (const table of ['nv_code_audit_findings', 'nv_code_audit_components', 'nv_code_audit_alerts']) {
        await owner.query(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`);
        await owner.query(`CREATE POLICY tenant ON ${table} USING (EXISTS (SELECT 1 FROM nv_code_audits a WHERE a.audit_id = ${table}.audit_id))`);
      }
    });
    await timings('with policies, 200 repositories', LARGE, true);
    await timings('with policies, 5 repositories', SMALL, true);

    const other = new Pool({ connectionString: urlFor(DATABASE, RUNTIME), max: 1 });
    console.log(`\na connection that carries no tenant reads ${(await other.query('SELECT count(*)::int AS n FROM nv_code_audits')).rows[0].n} audits`);
    await other.query(`SET app.identity_key = '${SMALL}'`);
    console.log(`as one tenant, changing another's audits changes ${(await other.query('UPDATE nv_code_audits SET score = 0 WHERE identity_key = $1', [LARGE])).rowCount} rows`);
    const moved = await other.query('UPDATE nv_code_audit_resolutions SET identity_key = $1 WHERE identity_key = $2', [LARGE, SMALL]).then(() => 'allowed', error => `refused: ${error.message}`);
    console.log(`moving its own rows to another tenant is ${moved}`);
    await other.end();
    console.log(`the tables' owner still reads ${Number((await withClient(urlFor(DATABASE), client => client.query('SELECT count(*)::int AS n FROM nv_code_audits'))).rows[0].n).toLocaleString('en')} audits: a policy does not bind the owner`);
  } finally {
    await drop(DATABASE);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
