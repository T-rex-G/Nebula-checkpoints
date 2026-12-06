'use strict';
/*
 * Does each statement name an owner of the rows it touches?
 *
 *   node test/data-architecture/sql-ownership.js
 *
 * The columns of each table are read from a scratch database migrated for
 * the purpose. A statement that reads or changes rows of a table is then
 * sorted by its own text: it names an identity, a tester, a governance scope
 * or a session; or it addresses a row by a key; or it names neither. The last
 * two are listed, since for them isolation rests on the caller.
 */
const path = require('node:path');
const { ROOT, urlFor, withClient, recreate, drop } = require('./local');
const { statements, tablesOf } = require('./sql-inventory');
const { runMigrations } = require('../../apps/api/src/platform/persistence/migrations.ts');

const OWNER = ['identity_key', 'actor_identity_key', 'tester_id', 'scope_key', 'identity_keys', 'session_key_hash', 'sid', 'session_id'];
const DATABASE = 'nv_da_columns';

(async () => {
  await recreate(DATABASE);
  let columns;
  try {
    columns = await withClient(urlFor(DATABASE), async client => {
      await runMigrations(client, { directory: path.join(ROOT, 'db', 'migrations'), logger: { info() {} } });
      const rows = (await client.query(`SELECT c.relname AS t, array_agg(a.attname::text) AS columns FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped WHERE n.nspname='public' AND c.relkind='r' GROUP BY 1`)).rows;
      return new Map(rows.map(row => [row.t, row.columns]));
    });
  } finally { await drop(DATABASE); }
  const names = list => text => list.some(column => new RegExp(`\\b${column}\\b`).test(text));
  const namesOwner = names(OWNER);
  const counts = { owner: 0, key: 0, none: 0 };
  const listed = [];
  for (const statement of statements().filter(candidate => candidate.how !== 'unresolved')) {
    const tables = tablesOf(statement.sql).filter(table => columns.has(table));
    if (!tables.length || !/^\s*(WITH|SELECT|UPDATE|DELETE)\b/i.test(statement.sql)) continue;
    const keyColumns = [...new Set(tables.flatMap(table => columns.get(table)).filter(column => /(?:_id|_key|_hash|^sid|^seq)$/.test(column)))];
    const carriesOwner = tables.some(table => columns.get(table).some(column => OWNER.includes(column)));
    if (namesOwner(statement.sql)) counts.owner += 1;
    else if (names(keyColumns)(statement.sql)) { counts.key += 1; if (carriesOwner) listed.push(['by a key', statement]); }
    else { counts.none += 1; listed.push(['no owner ', statement]); }
  }
  console.log(`${counts.owner + counts.key + counts.none} statements read or change rows: ${counts.owner} name an owner, ${counts.key} address a row by a key, ${counts.none} name neither`);
  console.log(`${listed.filter(entry => entry[0] === 'by a key').length} of those by a key are on a table that carries an owner:`);
  for (const [why, statement] of listed.sort((a, b) => a[0].localeCompare(b[0]) || a[1].file.localeCompare(b[1].file))) {
    console.log(`  ${why}  ${statement.file}:${statement.line}  ${statement.sql.slice(0, 120)}`);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
