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
 *   node scripts/db-role-grants.js check
 *     Connects with DATABASE_URL -- the service's own credential -- and reads
 *     what that role holds. Exits 1 where it may do anything the runtime role
 *     must not, or lacks anything the service needs. It also tries, inside a
 *     transaction it rolls back, to switch triggers off for its own session.
 *     Changes nothing.
 */

const { runtimeGrantStatements, readRuntimeStanding, runtimeDifferences } = require('../apps/api/src/platform/persistence/role-grants.ts');

async function check(env, connect) {
  const url = String(env.DATABASE_URL || '').trim();
  if (!url) throw new Error('DATABASE_URL is required');
  const client = await connect(url);
  try {
    const standing = await readRuntimeStanding(client);
    const { excess, missing } = runtimeDifferences(standing);
    /* Whether a session of this role may stop triggers firing for itself: asked for, and undone whatever the answer. */
    let triggersOff = false;
    await client.query('BEGIN');
    try {
      await client.query('SET LOCAL session_replication_role = replica');
      triggersOff = true;
    } catch { /* refused, as it should be */ }
    await client.query('ROLLBACK');
    const all = triggersOff ? [...excess, 'it may switch triggers off for its own session'] : [...excess];
    return { command: 'check', ok: all.length === 0 && missing.length === 0, role: standing.role, excess: all, missing };
  } finally { await client.end(); }
}

async function main(argv = process.argv.slice(2), env = process.env, dependencies = {}) {
  const [command, ...rest] = argv;
  if (command === 'statements' && rest.length === 3) {
    const [runtime, owner, database] = rest;
    return { command, ok: true, runtime, owner, database, statements: runtimeGrantStatements({ runtime, owner, database }) };
  }
  if (command === 'check' && rest.length === 0) {
    return check(env, dependencies.connect || (async url => {
      const { Client } = require('pg');
      const client = new Client({ connectionString: url, connectionTimeoutMillis: 10000 });
      await client.connect();
      return client;
    }));
  }
  throw new TypeError('Usage: db-role-grants.js statements <runtime role> <owner role> <database> | check');
}

if (require.main === module) {
  main().then(result => {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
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
