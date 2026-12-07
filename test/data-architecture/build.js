'use strict';
/*
 * A synthetic workspace of a chosen size.
 *
 *   node test/data-architecture/build.js nv_da_small 100 40
 *   node test/data-architecture/build.js nv_da_medium 1000 40
 *
 * 1. A scratch database, migrated by the release's own migrator.
 * 2. One seed tenant written through the release's own stores, so every row
 *    has the shape the application gives it: five repositories, each audited
 *    thirty times on two branches and scanned for credentials six times.
 * 3. The seed copied <copies> times in SQL. A copy is the seed's rows with
 *    their keys rewritten by one rule per column, applied alike to a key and
 *    to every reference to it, so every constraint the schema declares still
 *    holds. The first [large] copies belong to one tenant; every other copy
 *    is a tenant of its own.
 * 4. Events, sessions and recovery snapshots generated in SQL at that scale.
 */
const path = require('node:path');
const { Pool } = require('pg');
const { ROOT, urlFor, withClient, recreate, sha1, SEED_IDENTITY, auditResult, exposureFinding } = require('./local');
const { runMigrations } = require('../../apps/api/src/platform/persistence/migrations.ts');
const { CodeAuditHistory } = require('../../apps/api/src/modules/uranus/index.ts').auditHistory;
const { ExposureStore, EXPOSURE_CONFIG_VERSION } = require('../../apps/api/src/modules/quasar/index.ts');

const [database, copiesText, largeText] = process.argv.slice(2);
const copies = Number(copiesText);
const large = Number(largeText || 0);
if (!database || !Number.isSafeInteger(copies) || copies < 0 || !Number.isSafeInteger(large) || large < 0) {
  throw new Error('usage: node build.js nv_da_<name> <copies> [copies owned by the large tenant]');
}
const OWNER = 'seedorg';
const REPOS = ['api', 'web', 'worker', 'infra', 'mobile'];
const DAY = 24 * 60 * 60 * 1000;
const NOW = Date.now();

async function seed(pool) {
  const history = new CodeAuditHistory({ pool });
  const exposure = new ExposureStore({ pool });
  for (const repo of REPOS) {
    const scope = { provider: 'github', authority: 'github.com', owner: OWNER, repo };
    for (const ref of ['main', 'develop']) {
      for (let day = 29; day >= 0; day -= 1) {
        /* Forty findings a time; each audit two leave and two arrive, so resolutions accrue as they do in use. */
        const at = NOW - day * DAY - (ref === 'main' ? 0 : 3600000);
        await history.record({ scope, identityKey: SEED_IDENTITY, now: at, result: auditResult({ seed: repo, ref, at, first: (29 - day) * 2 + (ref === 'main' ? 0 : 500) }) });
      }
    }
    for (let scan = 5; scan >= 0; scan -= 1) {
      const at = NOW - scan * 5 * DAY;
      const requested = await exposure.requestScan({
        scope, identityKey: SEED_IDENTITY, requestedBy: 'seed', refName: 'refs/heads/main', commitSha: sha1(`${repo}:scan:${scan}`),
        rulesVersion: 1, engineVersion: 1, fingerprintKeyVersion: 1, configVersion: EXPOSURE_CONFIG_VERSION, idempotencyKey: `idem-${repo}-${scan}`.padEnd(13, '0'), now: at
      });
      const held = await exposure.claimScan({ now: at + 100 });
      if (!held || held.scan.scanId !== requested.scan.scanId) throw new Error('the seed scan was not the one claimed');
      await exposure.recordObservations({ scanId: requested.scan.scanId, claimOwner: held.claimOwner, now: at + 1000, findings: Array.from({ length: 25 }, (_, n) => exposureFinding(repo, n + (5 - scan))) });
      await exposure.finalizeScan({ scanId: requested.scan.scanId, claimOwner: held.claimOwner, state: 'complete', coverage: 'complete', now: at + 2000 });
    }
  }
}

/* How each key column is rewritten for copy g: the same rule for a key and for every reference to it. */
const tenant = `(CASE WHEN g <= ${large} THEN 0 ELSE g END)`;
const REWRITE = {
  identity_key: `encode(sha256(('${SEED_IDENTITY}:' || ${tenant})::bytea), 'hex')`,
  owner_login: `'org-' || ${tenant}`,
  repo_name: `s.repo_name || '-' || g`,
  audit_id: `md5(s.audit_id::text || ':' || g)::uuid`,
  scan_id: `md5(s.scan_id::text || ':' || g)::uuid`,
  parent_scan_id: `CASE WHEN s.parent_scan_id IS NULL THEN NULL ELSE md5(s.parent_scan_id::text || ':' || g)::uuid END`
};
/* Parents before children. */
const FAMILY = ['nv_code_audits', 'nv_code_audit_findings', 'nv_code_audit_components', 'nv_code_audit_alerts', 'nv_code_audit_resolutions',
  'nv_exposure_scans', 'nv_exposure_findings', 'nv_exposure_observations', 'nv_exposure_history_sightings'];

async function amplify(client) {
  await client.query('SET synchronous_commit = off');
  for (const table of FAMILY) {
    const columns = (await client.query('SELECT attname FROM pg_attribute WHERE attrelid=$1::regclass AND attnum>0 AND NOT attisdropped ORDER BY attnum', [table])).rows.map(row => row.attname);
    /* The seed's rows are set aside first, so a copy is never copied. */
    await client.query(`CREATE TEMP TABLE seed_${table} AS SELECT * FROM ${table}`);
    const select = columns.map(column => (REWRITE[column] ? `${REWRITE[column]} AS ${column}` : `s.${column}`)).join(', ');
    const seedRows = Number((await client.query(`SELECT count(*)::int AS n FROM seed_${table}`)).rows[0].n);
    /* In slices, so one statement never holds more than a few million rows of work. */
    const slice = Math.max(1, Math.floor(2000000 / Math.max(1, seedRows)));
    let rows = 0;
    for (let from = 1; from <= copies; from += slice) {
      const result = await client.query(`INSERT INTO ${table} (${columns.join(', ')}) SELECT ${select} FROM seed_${table} s CROSS JOIN generate_series($1::int, $2::int) AS g`, [from, Math.min(copies, from + slice - 1)]);
      rows += result.rowCount;
    }
    if (rows) console.log(`${table}: ${rows.toLocaleString('en')} rows copied`);
  }
}

async function generate(client) {
  await client.query('SET synchronous_commit = off');
  const owner = tenant.replace(/\bg\b/g, 'r.g');
  /* Events: twelve a day for each repository, ninety days deep, so retention has something to remove. */
  let events = 0;
  for (let day = 0; day < 90; day += 10) {
    events += (await client.query(`
      INSERT INTO nv_intelligence_events(event_id, provider, owner, repo, identity_key, event_type, action, actor, target_type, target_id, ref,
        before_sha, after_sha, severity, risk_score, reasons, summary, paths, metadata, delivery_id, created_at)
      SELECT 'evt-' || r.g || '-' || r.repo || '-' || d || '-' || n, 'github', 'org-' || ${owner}, r.repo || '-' || r.g,
        encode(sha256(('${SEED_IDENTITY}:' || ${owner})::bytea), 'hex'),
        (ARRAY['push','pull_request','workflow_run','branch_protection_rule','member','repository'])[1 + (n % 6)], 'updated', 'user-' || (n % 40),
        'ref', 'refs/heads/main', 'refs/heads/main', md5(r.g || 'b' || d || n) || '00000000', md5(r.g || 'a' || d || n) || '00000000',
        (ARRAY['normal','normal','normal','elevated','high'])[1 + (n % 5)], (n * 7) % 100,
        '["A protected path changed"]'::jsonb, 'A push changed three files on the default branch',
        '["src/app/server.ts","package.json",".github/workflows/ci.yml"]'::jsonb, '{"commits":3,"forced":false}'::jsonb,
        md5('delivery' || r.g || d || n), now() - (d || ' days')::interval - (n || ' minutes')::interval
      FROM (SELECT g, repo FROM generate_series(0, $1::int) AS g CROSS JOIN unnest($2::text[]) AS repo) r
      CROSS JOIN generate_series($3::int, $4::int) AS d CROSS JOIN generate_series(1, 12) AS n`,
    [copies, REPOS, day, Math.min(89, day + 9)])).rowCount;
  }
  console.log(`nv_intelligence_events: ${events.toLocaleString('en')} rows generated`);
  /* Each tenant is a principal that owns its scope, as a sign-in leaves it: a session row carries no other key. */
  const tenants = `SELECT g, encode(sha256(('${SEED_IDENTITY}:' || g)::bytea), 'hex') AS scope_key, md5('principal' || g)::uuid AS principal_id FROM generate_series(0, $1::int) AS g`;
  await client.query(`INSERT INTO nv_identity_principals(principal_id) SELECT principal_id FROM (${tenants}) tenant`, [copies]);
  await client.query(`INSERT INTO nv_external_identities(provider, authority, subject, principal_id, login)
    SELECT 'github', 'github.com', (g + 1)::text, principal_id, 'tenant-' || g FROM (${tenants}) tenant`, [copies]);
  await client.query(`INSERT INTO nv_identity_scopes(scope_key, state, origin, basis, principal_id, provider, authority, subject, connection)
    SELECT scope_key, 'owned', 'issued', 'provider-id', principal_id, 'github', 'github.com', (g + 1)::text, 'account:' || (g + 1) FROM (${tenants}) tenant`, [copies]);
  /* Sessions: twenty a tenant, each about two kilobytes sealed. */
  await client.query(`
    INSERT INTO nv_sessions(sid, data, identity_keys, principal_ids, updated, revision)
    SELECT md5('sid' || g || '-' || n), repeat(md5(g || '.' || n), 64), ARRAY[encode(sha256(('${SEED_IDENTITY}:' || g)::bytea), 'hex')], ARRAY[md5('principal' || g)::uuid], now() - ((n % 7) || ' days')::interval, n
    FROM generate_series(0, $1::int) AS g CROSS JOIN generate_series(1, 20) AS n`, [copies]);
  /* Recovery snapshots: three a repository, each a manifest of two hundred paths. */
  await client.query(`
    INSERT INTO nv_recovery_snapshots(snapshot_id, provider, owner, repo, identity_key, snapshot, signature, created_at)
    SELECT md5('snap' || g || repo || n), 'github', 'org-' || ${tenant}, repo || '-' || g, encode(sha256(('${SEED_IDENTITY}:' || ${tenant})::bytea), 'hex'),
      jsonb_build_object('ref', 'main', 'commit', md5(g || repo || n), 'files', (SELECT jsonb_agg(jsonb_build_object('path', 'src/file-' || f || '.ts', 'sha', md5(f::text))) FROM generate_series(1, 200) f)),
      md5('sig' || g || repo || n), now() - (n || ' days')::interval
    FROM generate_series(0, $1::int) AS g CROSS JOIN unnest($2::text[]) AS repo CROSS JOIN generate_series(1, 3) AS n`, [copies, REPOS]);
}

(async () => {
  await recreate(database);
  await withClient(urlFor(database), client => runMigrations(client, { directory: path.join(ROOT, 'db', 'migrations'), logger: { info() {} } }));
  const pool = new Pool({ connectionString: urlFor(database), max: 4 });
  try { await seed(pool); } finally { await pool.end(); }
  await withClient(urlFor(database), async client => {
    if (copies) await amplify(client);
    await generate(client);
  });
  await withClient(urlFor(database), client => client.query('VACUUM (ANALYZE)'));
  const sizes = await withClient(urlFor(database), async client => (await client.query(`
    SELECT c.relname AS name, c.reltuples::bigint AS rows, pg_size_pretty(pg_total_relation_size(c.oid)) AS size,
      CASE WHEN c.reltuples > 0 THEN (pg_total_relation_size(c.oid) / c.reltuples)::int END AS bytes_a_row
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r' AND c.reltuples > 100 ORDER BY pg_total_relation_size(c.oid) DESC`)).rows);
  console.log(`\n${database}: ${(copies + 1) * REPOS.length} repositories`);
  for (const row of sizes) console.log(`  ${row.name.padEnd(30)} ${Number(row.rows).toLocaleString('en').padStart(12)} rows  ${row.size.padStart(9)}  ${String(row.bytes_a_row).padStart(6)} bytes a row`);
})().catch(error => { console.error(error); process.exitCode = 1; });
