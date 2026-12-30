#!/usr/bin/env node
'use strict';

/*
 * What this deployment is configured for, and what it is missing.
 *
 * The only way to discover what Nebulavisory needed was to start it and see
 * which error came first, fix that, and start it again. That loop is a poor
 * way to meet its environment variables.
 *
 * Two rules shape this script.
 *
 * It does not re-implement validation. Where the server has a loader --
 * requireIdentityProvider, normalizeDatabaseUrl, loadTrustedProxies, and the
 * configuration reading the server makes as it starts -- the doctor calls that
 * same loader and reports what it says. A second implementation would
 * eventually disagree with the first, and the one a person ran would not be
 * the one that decides whether the process boots.
 * test/doctor-startup-agreement.test.js starts the server to hold the two to
 * one answer.
 *
 * It never prints a value. Every answer here is "set" or "not set", with the
 * fallback the code would use. A configuration report that echoes secrets is
 * a secret-disclosure tool, and this one gets run on servers and pasted into
 * issues.
 *
 *   node scripts/doctor.js               runtime configuration for this profile
 *   node scripts/doctor.js --all         including operator, CI and tooling
 *   node scripts/doctor.js --group=ci    one group
 *   node scripts/doctor.js --json        machine-readable
 */

const { PRODUCT_NAME } = require('../packages/contracts/src/product.ts');
const { ENTRIES, GROUPS } = require('../src/config-registry');
const config = require('../apps/api/src/platform/config/config.ts');
const { loadSettings } = require('../apps/api/src/composition/configuration.ts');

const RUNTIME_GROUPS = Object.freeze(['server', 'database', 'accounts', 'limits', 'scanning']);

function parseArguments(argv) {
  const options = { all: false, json: false, group: null };
  for (const argument of argv) {
    if (argument === '--all') options.all = true;
    else if (argument === '--json') options.json = true;
    else if (argument.startsWith('--group=')) options.group = argument.slice(8);
    else if (argument === '--help' || argument === '-h') options.help = true;
    else throw new Error(`Unknown argument: ${argument}`);
  }
  if (options.group && !Object.hasOwn(GROUPS, options.group)) {
    throw new Error(`Unknown group: ${options.group}. Known groups: ${Object.keys(GROUPS).join(', ')}`);
  }
  return options;
}

function isSet(env, name) {
  return String(env[name] ?? '').trim() !== '';
}

/* The configuration variable a message names first, if it names one. */
function variableNamed(message) {
  let first = null;
  for (const { name } of ENTRIES) {
    const at = message.search(new RegExp(`\\b${name}\\b`));
    if (at >= 0 && (!first || at < first.at)) first = { name, at };
  }
  return first ? first.name : null;
}

function evaluate(env) {
  /*
   * Production as the deployment means it. The server compares NODE_ENV
   * exactly, and refuses one that is production in all but its case or
   * spacing; the report still lists what production will need.
   */
  const production = String(env.NODE_ENV || '').trim().toLowerCase() === 'production';
  const profile = String(env.NV_DEPLOYMENT_PROFILE || 'local').trim().toLowerCase();
  const problems = [];
  const notes = [];

  const reasons = {
    always: 'always required',
    production: production && 'NODE_ENV=production',
    'hosted-alpha': profile === 'hosted-alpha' && 'NV_DEPLOYMENT_PROFILE=hosted-alpha'
  };
  const rows = ENTRIES.map(entry => {
    const because = reasons[entry.requirement] || '';
    const row = { ...entry, set: isSet(env, entry.name), required: Boolean(because), because };
    if (row.required && !row.set) {
      problems.push({ severity: 'error', kind: 'requirement', name: entry.name, group: entry.group, detail: `${entry.name} is required (${because}).` });
    }
    return row;
  });

  /*
   * The authoritative checks, run rather than reimplemented. Each of these is
   * the same call the server makes at startup, so a pass here means the server
   * will get the same answer.
   */
  const check = (label, group, run) => {
    try { run(); }
    catch (error) { problems.push({ severity: 'error', kind: 'detail', name: variableNamed(error.message), group, detail: `${label}: ${error.message}` }); }
  };
  check('Identity provider', 'accounts', () => config.requireIdentityProvider(env));
  check('DATABASE_URL', 'database', () => config.normalizeDatabaseUrl(env.DATABASE_URL || '', {
    production, insecure: env.NV_DB_INSECURE === '1'
  }));
  check('NV_TRUSTED_PROXIES', 'server', () => config.loadTrustedProxies(env.NV_TRUSTED_PROXIES));
  if (production && !isSet(env, 'NV_TRUSTED_PROXIES')) {
    notes.push('Forwarding headers are not trusted. Behind a proxy, verify its source IP ranges and set NV_TRUSTED_PROXIES; until then clients share the proxy address rate limit.');
  }

  /*
   * The server's own reading of its configuration, as it makes it when it
   * starts (apps/api/src/composition/configuration.ts): the secrets, the keys
   * derived from them and every other setting. It stops at the first thing
   * wrong, as the server does. A refusal one of the loaders above has already
   * reported is not reported again; any other is the server refusing to start,
   * and is reported as that.
   */
  try { loadSettings(env); }
  catch (error) {
    const message = String(error && error.message || error);
    if (!problems.some(problem => problem.detail.endsWith(message))) {
      problems.push({ severity: 'error', kind: 'detail', name: variableNamed(message), detail: `The server refuses to start: ${message}` });
    }
  }

  /*
   * A precise problem supersedes the generic one. "SESSION_SECRET is required"
   * beside "SESSION_SECRET must be configured in production" is two lines for
   * one fact, and the reader has to work out they are the same fact. A
   * precise problem covers every variable it names.
   */
  const precise = problems.filter(problem => problem.kind === 'detail');
  const detailed = name => precise.some(problem => problem.name === name || new RegExp(`\\b${name}\\b`).test(problem.detail));
  const reported = problems.filter(problem => problem.kind !== 'requirement' || !detailed(problem.name));

  return { production, profile, rows, problems: reported, notes };
}

function render(result, options) {
  const scope = options.group ? [options.group]
    : options.all ? Object.keys(GROUPS)
      : RUNTIME_GROUPS;
  const lines = [];
  lines.push('');
  lines.push(`${PRODUCT_NAME} configuration  ·  profile ${result.profile}  ·  ${result.production ? 'production' : 'development'}`);
  if (!options.all && !options.group) {
    lines.push('Runtime configuration only. Use --all for operator, CI and tooling groups.');
  }
  lines.push('');

  for (const group of scope) {
    const rows = result.rows.filter(row => row.group === group);
    if (!rows.length) continue;
    const missing = rows.filter(row => row.required && !row.set).length;
    lines.push(`${GROUPS[group]}  (${rows.filter(row => row.set).length}/${rows.length} set${missing ? `, ${missing} missing` : ''})`);
    for (const row of rows) {
      const mark = row.set ? 'set' : row.required ? 'MISSING' : '—';
      const trailer = row.set ? ''
        : row.required ? `  required: ${row.because}`
          : row.fallback ? `  falls back to ${row.fallback}` : '';
      lines.push(`  ${mark.padEnd(8)} ${row.name.padEnd(44)}${trailer}`);
    }
    lines.push('');
  }

  if (result.notes.length) {
    lines.push('Notes');
    for (const note of result.notes) lines.push(`  · ${note}`);
    lines.push('');
  }
  if (result.problems.length) {
    lines.push(`Problems (${result.problems.length})`);
    for (const problem of result.problems) lines.push(`  · ${problem.detail}`);
    lines.push('');
    lines.push('This deployment will not start correctly until these are resolved.');
  } else {
    lines.push('No problems found for this profile.');
  }
  lines.push('');
  return lines.join('\n');
}

function main(argv, env) {
  const options = parseArguments(argv);
  if (options.help) {
    process.stdout.write(`\nnode scripts/doctor.js [--all] [--group=NAME] [--json]\n\n`
      + `Groups: ${Object.keys(GROUPS).join(', ')}\n\n`);
    return 0;
  }
  const result = evaluate(env);
  if (options.json) {
    process.stdout.write(`${JSON.stringify({
      profile: result.profile,
      production: result.production,
      problems: result.problems,
      notes: result.notes,
      variables: result.rows.map(row => ({
        name: row.name, group: row.group, requirement: row.requirement, set: row.set, required: row.required
      }))
    }, null, 2)}\n`);
  } else {
    process.stdout.write(render(result, options));
  }
  return result.problems.length ? 1 : 0;
}

if (require.main === module) {
  try { process.exit(main(process.argv.slice(2), process.env)); }
  catch (error) { process.stderr.write(`${error.message}\n`); process.exit(2); }
}

module.exports = { evaluate, main, RUNTIME_GROUPS };
