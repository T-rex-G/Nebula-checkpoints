'use strict';
/*
 * The Overview's audit reads with the planner's just-in-time compilation on and off.
 *
 *   node test/data-architecture/jit.js nv_da_medium
 */
const { Pool } = require('pg');
const { urlFor, identityOf, median, elapsed } = require('./local');
const { CodeAuditHistory } = require('../../apps/api/src/modules/uranus/index.ts').auditHistory;

(async () => {
  const database = process.argv[2];
  for (const jit of ['on', 'off']) {
    const pool = new Pool({ connectionString: urlFor(database), max: 3, options: `-c jit=${jit}` });
    const history = new CodeAuditHistory({ pool });
    const small = (await pool.query(`SELECT identity_key FROM nv_code_audits WHERE owner_login NOT IN ('org-0', 'seedorg') ORDER BY owner_login DESC LIMIT 1`)).rows[0];
    for (const [name, identityKey] of [['5 repositories', small && small.identity_key], ['200 repositories', identityOf(0)]]) {
      if (!identityKey) continue;
      const workspace = { provider: 'github', authority: 'github.com', identityKey };
      const times = { overview: [], inbox: [] };
      for (let i = 0; i < 9; i += 1) {
        let started = process.hrtime.bigint(); await history.workspace(workspace); times.overview.push(elapsed(started));
        started = process.hrtime.bigint(); await history.workspaceFindings(workspace); times.inbox.push(elapsed(started));
      }
      console.log(`jit ${jit.padEnd(3)}  ${name.padEnd(17)} the Overview ${`${median(times.overview)} ms`.padStart(10)}   the findings inbox ${`${median(times.inbox)} ms`.padStart(10)}`);
    }
    await pool.end();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
