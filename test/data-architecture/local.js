'use strict';
/*
 * What every program of the data-architecture investigation shares
 * (docs/architecture/mission/DATA_ARCHITECTURE.md).
 *
 * They run against a PostgreSQL server on this machine and no other. The
 * server is named by NV_TEST_DATABASE_URL, as for the PostgreSQL suites, and a
 * name that is not a loopback address is refused before anything connects.
 * Every database a program creates or drops is named nv_da_*, so nothing else
 * on the server can be touched by a mistyped argument.
 *
 * The programs that read what the server was sent need the server started
 * with shared_preload_libraries = 'pg_stat_statements'.
 */
const crypto = require('node:crypto');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..');
const LOOPBACK = Object.freeze(['localhost', '127.0.0.1', '::1', '[::1]']);

function adminUrl() {
  const value = String(process.env.NV_TEST_DATABASE_URL || '').trim();
  if (!value) throw new Error('NV_TEST_DATABASE_URL is required: these programs run against a local PostgreSQL server');
  const url = new URL(value);
  if (!LOOPBACK.includes(url.hostname)) throw new Error('NV_TEST_DATABASE_URL must name a server on this machine');
  return url;
}

function databaseName(name) {
  if (!/^nv_da_[a-z0-9_]{1,40}$/.test(String(name || ''))) throw new Error('a database of these programs is named nv_da_<letters, digits, underscores>');
  return name;
}

/* The URL of one of these programs' databases, optionally as another role. */
function urlFor(name, role) {
  const url = adminUrl();
  url.pathname = `/${databaseName(name)}`;
  if (role) { url.username = role; url.password = ''; }
  return url.toString();
}

async function withClient(connectionString, run) {
  const { Client } = require('pg');
  const client = new Client({ connectionString });
  await client.connect();
  try { return await run(client); } finally { await client.end(); }
}

async function recreate(name) {
  databaseName(name);
  await withClient(adminUrl().toString(), async admin => {
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    await admin.query(`CREATE DATABASE ${name}`);
  });
}

async function drop(name) {
  databaseName(name);
  await withClient(adminUrl().toString(), admin => admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`));
}

/* A copy of one of these databases, made by the server from its files. */
async function copy(source, target) {
  databaseName(source); databaseName(target);
  await withClient(adminUrl().toString(), async admin => {
    await admin.query(`DROP DATABASE IF EXISTS ${target} WITH (FORCE)`);
    await admin.query(`CREATE DATABASE ${target} TEMPLATE ${source}`);
  });
}

async function statementStatistics(client) {
  try {
    await client.query('CREATE EXTENSION IF NOT EXISTS pg_stat_statements');
    await client.query('SELECT pg_stat_statements_reset()');
  } catch (error) {
    throw new Error(`this program reads what the server was sent: start it with shared_preload_libraries = 'pg_stat_statements' (${error.message})`);
  }
}

const sha256 = text => crypto.createHash('sha256').update(String(text)).digest('hex');
const sha1 = text => crypto.createHash('sha1').update(String(text)).digest('hex');
const md5 = text => crypto.createHash('md5').update(String(text)).digest('hex');

/* The synthetic workspace's tenants: build.js gives copy g the identity identityOf(g), and the large tenant is identityOf(0). */
const SEED_IDENTITY = sha256('data-architecture-seed-identity');
const identityOf = tenant => sha256(`${SEED_IDENTITY}:${tenant}`);
const median = list => { const sorted = [...list].sort((a, b) => a - b); return Math.round(sorted[Math.floor(sorted.length / 2)] * 100) / 100; };
const elapsed = started => Number(process.hrtime.bigint() - started) / 1e6;

/* The fixtures the stores accept: a finding and an audit of the code audit, a finding of an exposure scan. */
function auditFinding(seed, n) {
  const severities = ['critical', 'serious', 'warning', 'warning', 'serious', 'warning'];
  const rules = ['SEC-011', 'SEC-012', 'SEC-020', 'INJ-001', 'INJ-004', 'CFG-003', 'AUT-002', 'CRY-001'];
  const categories = ['code', 'code', 'access', 'secrets', 'code', 'supply-chain'];
  return {
    id: sha256(`${seed}:finding:${n}`).slice(0, 24), rule: rules[n % rules.length], category: categories[n % categories.length],
    severity: severities[n % severities.length], path: `src/${seed}/module-${n % 37}/handler-${n}.ts`, line: 10 + (n % 400),
    title: 'A request value reaches a sensitive sink without validation', why: 'The value is read from the request and used as written.',
    fix: 'Validate the value against an allowlist before it is used.', detail: null, prompt: 'Confirm the route is reachable by an unauthenticated caller.',
    verdict: 'needs-validation', evidence: 'traced', trace: null
  };
}
function auditResult({ seed, ref = 'main', at, first = 0, findings = 40, components = 300 }) {
  return {
    commitSha: sha1(`${seed}:${ref}:${at}`), ref, auditedAt: new Date(at).toISOString(), score: 70, grade: 'C', capped: false, capReason: null,
    engine: { name: 'Uranus', version: '3.0.0', ruleset: 'a'.repeat(64) }, categories: [{ id: 'code', score: 70 }, { id: 'access', score: 80 }],
    findings: Array.from({ length: findings }, (_, n) => auditFinding(seed, first + n)), suppressed: [],
    dependencyRisk: { exploited: 0, bands: { urgent: 0, high: 1, moderate: 3, low: 9 } }, coverage: { read: 420, eligible: 420, complete: true },
    components: Array.from({ length: components }, (_, n) => ({ ecosystem: 'npm', name: `package-${n}`, version: `${1 + (n % 9)}.${n % 20}.${n % 7}`, direct: n % 5 === 0, dev: n % 11 === 0 })),
    componentsTruncated: 0
  };
}
function exposureFinding(seed, n) {
  return {
    fingerprint: sha256(`${seed}:exposure:${n}`), fingerprintKeyVersion: 1, rulesVersion: 1, engineVersion: 1,
    rule: n % 3 === 0 ? 'github-token' : 'aws-access-key', path: `config/${seed}/settings-${n}.yaml`, placeholder: `<credential #${n + 1}>`,
    occurrences: [{ line: 4 + (n % 900), column: 11 }], occurrenceCount: 1, truncated: false
  };
}

module.exports = {
  ROOT, adminUrl, databaseName, urlFor, withClient, recreate, drop, copy, statementStatistics,
  sha256, sha1, md5, SEED_IDENTITY, identityOf, median, elapsed, auditFinding, auditResult, exposureFinding
};
