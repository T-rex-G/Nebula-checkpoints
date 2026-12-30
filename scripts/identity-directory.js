'use strict';

/*
 * The identity directory, for the operator: what is held, who signed in under
 * the name it was kept under, and the decisions only a person can make.
 *
 * Reading (changes nothing):
 *   node scripts/identity-directory.js scopes [--state held|owned|retired]
 *   node scripts/identity-directory.js scope --key <scope key>
 *     The scope, how many rows each table keeps under it, every principal
 *     that claimed it and every principal whose sign-in it refused, with the
 *     provider identities bound to each. Counts and identifiers; never the
 *     kept rows.
 *   node scripts/identity-directory.js principal --id <id> | --subject <provider's id> | --login <login>
 *     The principal: its status, the provider identities bound to it, the
 *     scopes it owns, how many sessions it has, and its latest refused
 *     sign-ins. A login finds whom to look at and decides nothing: every
 *     principal whose provider last gave that login is shown, and the subject
 *     beside each says which account it is. --provider names a provider other
 *     than clerk: github is that of the accounts of releases before NX-9.
 *
 * Deciding (each is recorded with who decided and why, and cannot be undone
 * by deleting the record):
 *   release --key <scope key> --principal <id> [--retire-current yes] --confirm RELEASE
 *     A held scope becomes the principal's. Do this only once it is
 *     established, outside this tool, that the history is that person's: a
 *     claim shows who holds the name now, and nothing about who wrote the rows.
 *   hold --key <scope key> --confirm HOLD
 *   retire --key <scope key> --confirm RETIRE
 *   purge --key <retired scope key> --backup "<where the backup is>" --confirm PURGE
 *     The rows kept under a retired scope, removed, and what was removed
 *     recorded by table. Take and verify a backup first and name it. A
 *     repository's governance records that name the key are not removed.
 *     This cannot be undone except from the backup.
 *   suspend | restore | close --principal <id> --confirm SUSPEND | RESTORE | CLOSE
 *   revoke-sessions --principal <id> --confirm REVOKE
 *
 * Every decision also takes --actor <who> and --reason "<why>". DATABASE_URL
 * names the database, and the credential must be able to write the directory.
 */

const { createIdentityDirectory } = require('../apps/api/src/modules/identity-access/index.ts');

const READS = Object.freeze({
  scopes: { needs: [], allows: ['state'] },
  scope: { needs: ['key'], allows: [] },
  principal: { needs: [], allows: ['id', 'subject', 'login', 'provider'] }
});
const DECISIONS = Object.freeze({
  release: { confirm: 'RELEASE', needs: ['key', 'principal'], allows: ['retire-current'] },
  hold: { confirm: 'HOLD', needs: ['key'], allows: [] },
  retire: { confirm: 'RETIRE', needs: ['key'], allows: [] },
  purge: { confirm: 'PURGE', needs: ['key', 'backup'], allows: [] },
  suspend: { confirm: 'SUSPEND', needs: ['principal'], allows: [] },
  restore: { confirm: 'RESTORE', needs: ['principal'], allows: [] },
  close: { confirm: 'CLOSE', needs: ['principal'], allows: [] },
  'revoke-sessions': { confirm: 'REVOKE', needs: ['principal'], allows: [] }
});
const SCOPE_KEY = /^[0-9a-f]{64}$/;
const PRINCIPAL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const USAGE = 'Usage: identity-directory.js scopes [--state <state>] | scope --key <key> | principal --id <id> | --subject <provider id> | --login <login> | <decision> ... --actor <who> --reason "<why>" --confirm <WORD>';

function usage(message) {
  return Object.assign(new TypeError(message || USAGE), { code: 'IDENTITY_CLI_INVALID' });
}

function parse(argv) {
  const args = [...argv];
  const command = String(args.shift() || '');
  if (!Object.hasOwn(READS, command) && !Object.hasOwn(DECISIONS, command)) throw usage();
  const given = {};
  while (args.length) {
    const flag = String(args.shift());
    const value = args.shift();
    if (!flag.startsWith('--') || value === undefined || Object.hasOwn(given, flag.slice(2))) throw usage();
    given[flag.slice(2)] = String(value);
  }
  const decision = Object.hasOwn(DECISIONS, command) ? DECISIONS[command] : null;
  const reading = decision ? null : READS[command];
  const allowed = reading ? [...reading.needs, ...reading.allows] : [...decision.needs, ...decision.allows, 'actor', 'reason', 'confirm'];
  const required = reading ? reading.needs : [...decision.needs, 'actor', 'reason', 'confirm'];
  if (Object.keys(given).some(name => !allowed.includes(name)) || required.some(name => !given[name])) throw usage();
  if (command === 'principal') {
    if (['id', 'subject', 'login'].filter(name => given[name]).length !== 1) throw usage('principal takes one of --id, --subject or --login');
    if (given.id && !PRINCIPAL_ID.test(given.id)) throw usage('--id is a principal id');
    if (given.provider && !/^[a-z][a-z0-9-]{0,31}$/.test(given.provider)) throw usage('--provider is a provider\'s name');
  }
  if (given.state && !['held', 'owned', 'retired'].includes(given.state)) throw usage('--state is held, owned or retired');
  if (given.key && !SCOPE_KEY.test(given.key)) throw usage('--key is a 64-character scope key');
  if (given.principal && !PRINCIPAL_ID.test(given.principal)) throw usage('--principal is a principal id');
  if (given['retire-current'] && given['retire-current'] !== 'yes') throw usage('--retire-current takes yes');
  if (decision && given.confirm !== decision.confirm) throw usage(`${command} requires --confirm ${decision.confirm}`);
  return { command, given };
}

async function run({ command, given }, directory) {
  const decided = { actor: given.actor, reason: given.reason };
  switch (command) {
    case 'scopes': return { scopes: await directory.listScopes(given.state) };
    case 'scope': {
      const scope = await directory.describeScope(given.key);
      if (!scope) throw Object.assign(new Error('No such scope'), { code: 'IDENTITY_SCOPE_UNKNOWN' });
      return { scope };
    }
    case 'principal': return { principals: await directory.findPrincipals({ principalId: given.id, subject: given.subject, login: given.login, provider: given.provider }) };
    case 'release': return { released: await directory.releaseScope({ scopeKey: given.key, principalId: given.principal, retireCurrent: given['retire-current'] === 'yes', ...decided }) };
    case 'hold': return { settled: await directory.settleScope({ scopeKey: given.key, state: 'held', ...decided }) };
    case 'retire': return { settled: await directory.settleScope({ scopeKey: given.key, state: 'retired', ...decided }) };
    case 'purge': return { purged: await directory.purgeScope({ scopeKey: given.key, backup: given.backup, ...decided }) };
    case 'suspend': return { principal: await directory.setPrincipalStatus({ principalId: given.principal, status: 'suspended', ...decided }) };
    case 'restore': return { principal: await directory.setPrincipalStatus({ principalId: given.principal, status: 'active', ...decided }) };
    case 'close': return { principal: await directory.setPrincipalStatus({ principalId: given.principal, status: 'closed', ...decided }) };
    default: return { sessions: await directory.revokeSessions({ principalId: given.principal, ...decided }) };
  }
}

async function main(argv = process.argv.slice(2), env = process.env, dependencies = {}) {
  const parsed = parse(argv);
  const url = String(env.DATABASE_URL || '').trim();
  if (!url) throw usage('DATABASE_URL is required');
  const pool = dependencies.pool || (() => {
    const { Pool } = require('pg');
    return new Pool({ connectionString: url, max: 1, connectionTimeoutMillis: 10000 });
  })();
  try {
    return { command: parsed.command, ok: true, ...(await run(parsed, createIdentityDirectory({ pool: () => pool }))) };
  } catch (error) {
    /*
     * A decision is made as the role that owns the directory (ADR-101). With the service's own credential the
     * database refuses it, and what it says is about a privilege; this says what to do.
     */
    if (error && error.code === '42501') {
      throw Object.assign(new Error('This is the owner role\'s to do. Connect with the credential of the role that owns the tables, not the service\'s.'), { code: 'IDENTITY_OWNER_REQUIRED' });
    }
    throw error;
  } finally {
    if (!dependencies.pool) await pool.end();
  }
}

if (require.main === module) {
  main().then(result => {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  }).catch(error => {
    /* A refusal carries its own code and words. Anything else may carry the address it was given: only its code is written. */
    const code = error && /^[A-Z0-9_]{3,40}$/.test(String(error.code || '')) ? String(error.code) : '';
    const own = error instanceof TypeError || (error && Number.isInteger(error.status)) || code === 'IDENTITY_SCOPE_UNKNOWN';
    process.stderr.write(`${JSON.stringify({ ok: false, ...(code ? { code } : {}), error: own ? error.message : 'The identity directory could not be reached or refused the change' })}\n`);
    process.exitCode = 1;
  });
}

module.exports = { main, parse };
