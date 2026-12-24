'use strict';

/*
 * The privileges of the role the server runs as: what they should be, and
 * what a credential actually holds (ADR-101).
 *
 *   node scripts/db-role-grants.js statements <runtime role> <owner role> <database>
 *     Writes out the statements that make an existing role the runtime role.
 *     Touches nothing, connects to nothing. They are the operator's to read
 *     and to run, as the owner. The role is created first, by the operator,
 *     with a password of the operator's own:
 *       CREATE ROLE <runtime role> LOGIN PASSWORD '<generated>';
 *
 *   node scripts/db-role-grants.js sql <runtime role> <owner role> <database> > grants.sql
 *     The same statements as a file psql runs, and nothing else on the output:
 *       psql --single-transaction -v ON_ERROR_STOP=1 -f grants.sql
 *     The last ones set the runtime role's own settings, which PostgreSQL
 *     allows a superuser, or a role with CREATEROLE that administers it. Where
 *     the owner is neither, a superuser runs the file.
 *
 *   node scripts/db-role-grants.js native <reader role> <writer role> > native-grants.sql
 *     The statements that give the native plane's two roles what they hold at
 *     this release's schema, and nothing else, as the same kind of file. Run by
 *     the owner, with the plane stopped, after a migration and on a restored
 *     database. For an earlier release's plane, use that release's own list.
 *
 *   node scripts/db-role-grants.js check
 *     Connects with DATABASE_URL -- the service's own credential -- and reads
 *     what that role holds. Exits 1 where it may do anything the runtime role
 *     must not, lacks anything the service needs, or has not the settings that
 *     `sql` gives it (`differing`): a role made again for a restored database
 *     has none. It also tries, inside a transaction it rolls back, to switch
 *     triggers off for its own session. Changes nothing.
 */

const { nativeGrantStatements, runtimeGrantStatements, readRuntimeStanding, runtimeDifferences, TRIGGERS_OFF } = require('../apps/api/src/platform/persistence/role-grants.ts');
const { readSessionSettings, settingDifferences } = require('../apps/api/src/platform/persistence/role-settings.ts');

/* Statements as a file psql runs: a comment that says how, then each one ended. */
const asFile = statements => `-- Run whole: psql --single-transaction -v ON_ERROR_STOP=1 -f <this file>\n${statements.map(statement => `${statement};\n`).join('')}`;

async function check(env, connect) {
  const url = String(env.DATABASE_URL || '').trim();
  if (!url) throw new Error('DATABASE_URL is required');
  const client = await connect(url);
  try {
    /* Named in the answer: after a restore the same role may stand on two databases, and the check has to be of the right one. */
    const { rows: [{ database }] } = await client.query('SELECT current_database() AS database');
    const standing = await readRuntimeStanding(client);
    const { excess, missing } = runtimeDifferences(standing);
    /* The role's own settings go with the role and not with a database, so no backup of one brings them back. */
    const differing = settingDifferences(await readSessionSettings(client));
    /* Whether a session of this role may stop triggers firing for itself: asked for, and undone whatever the answer. */
    let triggersOff = false;
    await client.query('BEGIN');
    try {
      await client.query('SET LOCAL session_replication_role = replica');
      triggersOff = true;
    } catch { /* refused, as it should be */ }
    await client.query('ROLLBACK');
    const all = triggersOff && !excess.includes(TRIGGERS_OFF) ? [...excess, TRIGGERS_OFF] : [...excess];
    return { command: 'check', ok: all.length === 0 && missing.length === 0 && differing.length === 0, database, role: standing.role, excess: all, missing, differing };
  } finally { await client.end(); }
}

async function main(argv = process.argv.slice(2), env = process.env, dependencies = {}) {
  const [command, ...rest] = argv;
  if ((command === 'statements' || command === 'sql') && rest.length === 3) {
    const [runtime, owner, database] = rest;
    const statements = runtimeGrantStatements({ runtime, owner, database });
    if (command === 'statements') return { command, ok: true, runtime, owner, database, statements };
    return { command, ok: true, sql: asFile(statements) };
  }
  if (command === 'native' && rest.length === 2) {
    const statements = nativeGrantStatements({ reader: rest[0], writer: rest[1] });
    return { command, ok: true, statements, sql: asFile(statements) };
  }
  if (command === 'check' && rest.length === 0) {
    return check(env, dependencies.connect || (async url => {
      const { Client } = require('pg');
      const client = new Client({ connectionString: url, connectionTimeoutMillis: 10000 });
      await client.connect();
      return client;
    }));
  }
  throw new TypeError('Usage: db-role-grants.js statements|sql <runtime role> <owner role> <database> | native <reader role> <writer role> | check');
}

if (require.main === module) {
  main().then(result => {
    process.stdout.write(result.sql ?? `${JSON.stringify(result, null, 2)}\n`);
    if (!result.ok) process.exitCode = 1;
  }).catch(error => {
    /* The message of a connection failure can carry the address it was given: only its code is written. */
    const code = error && /^[A-Z0-9_]{3,40}$/.test(String(error.code || '')) ? String(error.code) : '';
    const said = error instanceof TypeError || (error && error.message === 'DATABASE_URL is required');
    process.stderr.write(`${JSON.stringify({ ok: false, error: said ? error.message : `Could not read the role's privileges${code ? ` (${code})` : ''}` })}\n`);
    process.exitCode = 1;
  });
}

module.exports = { main };
