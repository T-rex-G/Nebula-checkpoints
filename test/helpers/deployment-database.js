'use strict';
/*
 * A database that a release of some time had, and the four roles of a
 * deployment on one (docs/operations/DEPLOY_VPS.md, section 8): the owner, who
 * migrates and decides, the server's, and the plane's reader and writer.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Client, Pool } = require('pg');
const { loadBaseline, loadMigrations, runMigrations } = require('../../apps/api/src/platform/persistence/migrations.ts');
const { nativeGrantStatements, runtimeGrantStatements } = require('../../apps/api/src/platform/persistence/role-grants.ts');
const { disposableDatabase } = require('./disposable-database');

const DIRECTORY = path.join(__dirname, '..', '..', 'db', 'migrations');
const quiet = { info() {} };

const made = [];
process.once('exit', () => { for (const directory of made) fs.rmSync(directory, { recursive: true, force: true }); });

/* The migrations of one lineage up to a number, as a release of then had them. The directory goes with the process. */
function upTo(number, { baseline = false } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-up-to-'));
  made.push(directory);
  for (const { id, file, sql } of loadMigrations(DIRECTORY)) if (id.split('_', 1)[0] <= number) fs.writeFileSync(path.join(directory, file), sql);
  if (baseline) {
    const [first] = loadBaseline(DIRECTORY);
    fs.mkdirSync(path.join(directory, 'baseline'));
    fs.writeFileSync(path.join(directory, 'baseline', first.file), first.sql);
  }
  return directory;
}

async function on(url, work) {
  const client = new Client({ connectionString: url });
  client.on('error', () => {});
  await client.connect();
  try { return await work(client); } finally { await client.end(); }
}

/* One connection of a pool, for what needs a transaction. */
async function oneOf(pool, work) {
  const client = await pool.connect();
  try { return await work(client); } finally { client.release(); }
}

/* A database at 042 and its roles, with no grant given yet: `migrate` brings it to the newest, and `grant` runs this release's statements whole. */
async function deployment(purpose, work) {
  const tag = crypto.randomBytes(5).toString('hex');
  const roles = Object.fromEntries(['owner', 'runtime', 'reader', 'writer'].map(role => [role, `nv_dd_${role}_${tag}`]));
  const password = crypto.randomBytes(18).toString('hex');
  const database = await disposableDatabase(purpose);
  const urlAs = role => { const url = new URL(database.url); url.username = roles[role]; url.password = password; return url.toString(); };
  const pools = {};
  try {
    await on(database.url, async admin => {
      for (const role of Object.values(roles)) await admin.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'${role === roles.owner ? ' CREATEROLE' : ''}`);
      await admin.query(`ALTER DATABASE ${database.name} OWNER TO ${roles.owner}`);
      /* The owner here did not make the runtime role, so what changes that role's own settings is given to it as an administrator of it. */
      await admin.query(`GRANT ${roles.runtime} TO ${roles.owner} WITH ADMIN OPTION`);
    });
    for (const role of Object.keys(roles)) { pools[role] = new Pool({ connectionString: urlAs(role), max: 3 }); pools[role].on('error', () => {}); }
    const migrating = directory => oneOf(pools.owner, client => runMigrations(client, { directory, logger: quiet }));
    await migrating(upTo('042'));
    await pools.owner.query(`GRANT SELECT ON nv_schema_migrations TO ${roles.writer}`);
    await work({
      roles, pools, urlAs,
      migrate: () => migrating(DIRECTORY),
      grant: () => oneOf(pools.owner, async client => {
        await client.query('BEGIN');
        for (const statement of [...runtimeGrantStatements({ runtime: roles.runtime, owner: roles.owner, database: database.name }), ...nativeGrantStatements(roles)]) await client.query(statement);
        await client.query('COMMIT');
      })
    });
  } finally {
    for (const pool of Object.values(pools)) await pool.end().catch(() => {});
    await database.drop();
    const service = await disposableDatabase(purpose);
    await on(service.url, async admin => { for (const role of ['runtime', 'reader', 'writer', 'owner']) await admin.query(`DROP ROLE IF EXISTS ${roles[role]}`); });
    await service.drop();
  }
}

module.exports = { DIRECTORY, deployment, on, oneOf, quiet, upTo };
