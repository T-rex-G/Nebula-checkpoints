'use strict';
/*
 * Can the server run as a role that may only read and change rows?
 *
 *   node test/data-architecture/least-privilege.js
 *
 * An owner role creates and migrates the schema. A runtime role is granted
 * SELECT, INSERT, UPDATE and DELETE on its tables, the use of its sequences
 * and functions, and nothing else. The release's verifier, its real server
 * and its stores then run as the runtime role.
 *
 * The local server must let these roles connect without a password (trust
 * authentication on the loopback), as a scratch cluster does.
 */
const path = require('node:path');
const { spawn } = require('node:child_process');
const { Pool } = require('pg');
const { ROOT, adminUrl, urlFor, withClient, drop, sha256, sha1, auditResult, exposureFinding } = require('./local');
const { freePort } = require('../helpers/free-port');
const { serverEntry } = require('../helpers/server-entry');
const { runMigrations, verifyMigrations } = require('../../apps/api/src/platform/persistence/migrations.ts');
const { CodeAuditHistory } = require('../../apps/api/src/modules/uranus/index.ts').auditHistory;
const { ExposureStore, EXPOSURE_CONFIG_VERSION } = require('../../apps/api/src/modules/quasar/index.ts');

const DATABASE = 'nv_da_roles';
const OWNER = 'nv_da_owner';
const RUNTIME = 'nv_da_runtime';
const READER = 'nv_da_reader';
const MIGRATIONS = path.join(ROOT, 'db', 'migrations');
const attempt = async run => { try { return { ok: true, value: await run() }; } catch (error) { return { ok: false, code: error.code || '', error: String(error.message || error).slice(0, 120) }; } };
const say = (label, outcome) => console.log(`${(outcome.ok ? 'allowed' : `refused ${outcome.code}`).padEnd(14)} ${label}${outcome.ok ? (outcome.value === undefined ? '' : `: ${outcome.value}`) : `: ${outcome.error}`}`);

async function serverAs(role) {
  const port = freePort();
  const secret = label => sha256(`least-privilege-${label}`);
  let logs = '';
  const child = spawn(process.execPath, [serverEntry(ROOT)], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'], env: {
    PATH: process.env.PATH, PORT: String(port), NODE_ENV: 'production', NV_DEPLOYMENT_PROFILE: 'hosted-alpha', NV_DATABASE_MIGRATION_MODE: 'verify',
    DATABASE_URL: `${urlFor(DATABASE, role)}?sslmode=disable`, NV_DB_INSECURE: '1', SESSION_SECRET: secret('session'),
    NV_SNAPSHOT_SIGNING_KEY_ID: 'least-privilege', NV_SNAPSHOT_SIGNING_SECRET: secret('snapshot'), NV_ALPHA_ACCESS_MODE: 'invite', NV_ALPHA_INVITE_PEPPER: secret('pepper'),
    NV_ALPHA_TERMS_VERSION: '2026-07-29', NV_GOVERNANCE_AUDIT_SECRET: secret('governance'), PUBLIC_BASE_URL: 'https://least-privilege.example.test' } });
  child.stdout.on('data', chunk => { logs += chunk; });
  child.stderr.on('data', chunk => { logs += chunk; });
  try {
    for (let i = 0; i < 250; i += 1) {
      if (child.exitCode !== null) throw new Error(`the server exited ${child.exitCode} (it needs the built page: npm run build): ${(logs.split('\n').find(line => /Error/.test(line)) || logs).slice(0, 200)}`);
      const health = await fetch(`http://127.0.0.1:${port}/healthz`).catch(() => null);
      if (health && health.status === 200) break;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    const ready = await fetch(`http://127.0.0.1:${port}/readyz`);
    return { status: ready.status, body: await ready.json(), reason: (logs.split('\n').find(line => /DB unavailable|verification complete/.test(line)) || '').slice(0, 140) };
  } finally {
    if (child.exitCode === null) { const exited = new Promise(resolve => child.once('exit', resolve)); child.kill('SIGTERM'); await exited; }
  }
}

(async () => {
  await withClient(adminUrl().toString(), async admin => {
    await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
    for (const role of [OWNER, RUNTIME, READER]) {
      await admin.query(`DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='${role}') THEN CREATE ROLE ${role} LOGIN; END IF; END $$`);
    }
    await admin.query(`CREATE DATABASE ${DATABASE} OWNER ${OWNER}`);
    await admin.query(`REVOKE ALL ON DATABASE ${DATABASE} FROM PUBLIC`);
    await admin.query(`GRANT CONNECT ON DATABASE ${DATABASE} TO ${RUNTIME}, ${READER}`);
  });
  try {
    const migrated = await withClient(urlFor(DATABASE, OWNER), client => runMigrations(client, { directory: MIGRATIONS, logger: { info() {} } }));
    console.log(`the owner role migrated: ${migrated.applied.length} migrations`);
    await withClient(urlFor(DATABASE, OWNER), async owner => {
      await owner.query(`GRANT USAGE ON SCHEMA public TO ${RUNTIME}, ${READER}`);
      await owner.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${RUNTIME}`);
      await owner.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${RUNTIME}`);
      await owner.query(`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO ${RUNTIME}`);
      await owner.query(`GRANT SELECT ON ALL TABLES IN SCHEMA public TO ${READER}`);
    });

    console.log('\nthe runtime role: rows only');
    say('the release\'s verifier', await attempt(async () => (await withClient(urlFor(DATABASE, RUNTIME), client => verifyMigrations(client, { directory: MIGRATIONS }))).ok));
    say('reading the applied migrations, which is all a verifier needs', await attempt(() => withClient(urlFor(DATABASE, RUNTIME), async client => `${(await client.query('SELECT count(*)::int AS n FROM nv_schema_migrations')).rows[0].n} rows`)));
    const server = await serverAs(RUNTIME);
    console.log(`${'server'.padEnd(14)} /readyz ${server.status} ${JSON.stringify(server.body)}${server.reason ? `\n${' '.repeat(15)}${server.reason}` : ''}`);

    const pool = new Pool({ connectionString: urlFor(DATABASE, RUNTIME), max: 3 });
    const history = new CodeAuditHistory({ pool });
    const exposure = new ExposureStore({ pool });
    const scope = { provider: 'github', authority: 'github.com', owner: 'acme', repo: 'app' };
    const identity = sha256('least-privilege-identity');
    const now = Date.now();
    say('recording an audit', await attempt(async () => { await history.record({ scope, identityKey: identity, now: now - 2 * 86400000, result: auditResult({ seed: 'lp', at: now - 2 * 86400000, findings: 4, components: 3 }) }); }));
    say('recording the next, with its resolutions', await attempt(async () => `${(await history.record({ scope, identityKey: identity, now: now - 86400000, result: auditResult({ seed: 'lp', at: now - 86400000, first: 2, findings: 4, components: 3 }) })).resolutions} resolved`));
    say('requesting, claiming, recording and finishing a scan', await attempt(async () => {
      const requested = await exposure.requestScan({ scope, identityKey: identity, requestedBy: 'lp', refName: 'refs/heads/main', commitSha: sha1('lp-scan'), rulesVersion: 1, engineVersion: 1,
        fingerprintKeyVersion: 1, configVersion: EXPOSURE_CONFIG_VERSION, idempotencyKey: 'idem-00000001', now });
      const held = await exposure.claimScan({ now: now + 10 });
      await exposure.recordObservations({ scanId: requested.scan.scanId, claimOwner: held.claimOwner, now: now + 20, findings: [exposureFinding('lp', 1)] });
      await exposure.finalizeScan({ scanId: requested.scan.scanId, claimOwner: held.claimOwner, state: 'complete', coverage: 'complete', now: now + 30 });
    }));
    say('creating a table', await attempt(async () => { await pool.query('CREATE TABLE nv_da_should_not_exist (id int)'); }));
    say('dropping a table', await attempt(async () => { await pool.query('DROP TABLE nv_sessions'); }));
    say('emptying the evidence chain', await attempt(async () => { await pool.query('TRUNCATE nv_evidence_chain'); }));
    say('disabling the governance history\'s triggers', await attempt(async () => { await pool.query('ALTER TABLE nv_governance_audit DISABLE TRIGGER ALL'); }));
    /* The directory's rule on what a session may carry (ADR-100) stands on a trigger: a role that owns nothing cannot take it away, and is held by it. */
    say('disabling the rule on what a session may carry', await attempt(async () => { await pool.query('ALTER TABLE nv_sessions DISABLE TRIGGER nv_sessions_scope_guard'); }));
    say('rewriting that rule', await attempt(async () => { await pool.query('CREATE OR REPLACE FUNCTION nv_sessions_scope_guard() RETURNS trigger LANGUAGE plpgsql AS \'BEGIN RETURN NEW; END\''); }));
    say('switching triggers off for its own session', await attempt(async () => { await pool.query('SET session_replication_role = replica'); }));
    say('writing a session for a scope no principal it names owns', await attempt(async () => { await pool.query('INSERT INTO nv_sessions(sid,data,identity_keys) VALUES ($1,$2,$3::text[])', ['lp-earlier', 'sealed', [sha256('least-privilege-login')]]); }));
    await pool.end();

    console.log('\nthe read-only role');
    say('reading', await attempt(() => withClient(urlFor(DATABASE, READER), async client => `${(await client.query('SELECT count(*)::int AS n FROM nv_code_audits')).rows[0].n} audits`)));
    say('deleting', await attempt(async () => { await withClient(urlFor(DATABASE, READER), client => client.query('DELETE FROM nv_code_audits')); }));
  } finally {
    await drop(DATABASE);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
