'use strict';

/*
 * The settings of the role the server runs as: what they should be, and what
 * a session of this credential's role is given.
 *
 *   node scripts/db-role-settings.js statements <role>
 *     Writes out the statements that set the role. Touches nothing, connects
 *     to nothing. They are the operator's to read and to run, with a
 *     credential that may alter the role.
 *
 *   node scripts/db-role-settings.js check
 *     Connects with DATABASE_URL, asking for nothing as it connects, and
 *     reads back what the session was given. Exits 1 where that differs.
 *     Reads only.
 *
 * Nothing here changes a database.
 */

const { RUNTIME_ROLE_SETTINGS, roleSettingStatements, readSessionSettings, settingDifferences } = require('../apps/api/src/platform/persistence/role-settings.ts');

async function check(env, connect) {
  const url = String(env.DATABASE_URL || '').trim();
  if (!url) throw new Error('DATABASE_URL is required');
  const client = await connect(url);
  try {
    const read = await readSessionSettings(client);
    const role = (await client.query('SELECT current_user AS role')).rows[0].role;
    const differing = settingDifferences(read);
    return { command: 'check', ok: differing.length === 0, role, expected: RUNTIME_ROLE_SETTINGS, differing };
  } finally { await client.end(); }
}

async function main(argv = process.argv.slice(2), env = process.env, dependencies = {}) {
  const [command, ...rest] = argv;
  if (command === 'statements' && rest.length === 1) return { command, ok: true, role: rest[0], statements: roleSettingStatements(rest[0]) };
  if (command === 'check' && rest.length === 0) {
    return check(env, dependencies.connect || (async url => {
      const { Client } = require('pg');
      const client = new Client({ connectionString: url, connectionTimeoutMillis: 10000 });
      await client.connect();
      return client;
    }));
  }
  throw new TypeError('Usage: db-role-settings.js statements <role> | check');
}

if (require.main === module) {
  main().then(result => {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    if (!result.ok) process.exitCode = 1;
  }).catch(error => {
    /* The message of a connection failure can carry the address it was given: only its code is written. */
    const code = error && /^[A-Z0-9_]{3,40}$/.test(String(error.code || '')) ? String(error.code) : '';
    process.stderr.write(`${JSON.stringify({ ok: false, error: error instanceof TypeError || (error && error.message === 'DATABASE_URL is required') ? error.message : `Could not read the session's settings${code ? ` (${code})` : ''}` })}\n`);
    process.exitCode = 1;
  });
}

module.exports = { main };
