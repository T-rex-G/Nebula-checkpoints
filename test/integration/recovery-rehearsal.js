'use strict';

/*
 * Going back across a migration, rehearsed on a local server (NX-6, E1).
 *
 * The runner has no down migrations, so an application rolled back alone does
 * not run on a migrated database. The way back is the backup taken before the
 * upgrade, restored into a new database, under the release before. This does
 * all of it, in the order of docs/operations/runbooks/06-failed-deploy-rollback.md
 * ("Back across a migration"), with the operator's own tool:
 *
 *   a populated 042 database; fence, stop, back up, verify; migrate to this
 *   release and write to it; declare that release failed; show that neither
 *   the release before nor a restore over the migrated database is a way
 *   back; restore into an empty one, grant, check, compare; say what was lost.
 *
 *   node test/integration/recovery-rehearsal.js
 *     The database alone, from this checkout: 001 to 042 are immutable, so
 *     they are the release before's. test:restore-integration runs it.
 *
 *   node test/integration/recovery-rehearsal.js --fallback <checkout>
 *     With the release before itself: a clean, built checkout of the commit
 *     to go back to (npm ci, node scripts/build-web.js, cargo build --release
 *     --locked -p nv-control-plane), outside this one. It writes the rows it
 *     is later given back, is refused the migrated database, and works on the
 *     restored one. Needs this checkout's release programs too, and, for the
 *     count of what was sent off the machine, root and nft.
 *
 * Restored means the same: every table's rows by digest, the record of
 * migrations, the catalog and every role's privileges. Before the end the
 * comparison is itself tried on a changed row, a dropped table, a grant left
 * out and one too many, each undone.
 *
 * NV_TEST_DATABASE_URL names a disposable loopback server and its superuser,
 * and pg_dump and pg_restore of its version are on PATH. It says nothing
 * about a hosted database: its record says hosted: false.
 */
const assert = require('node:assert/strict');
const { execFile, execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const { promisify } = require('node:util');
const { Client } = require('pg');
const { loadMigrations, runMigrations, verifyMigrations } = require('../../apps/api/src/platform/persistence/migrations.ts');
const { restoreCommand } = require('../../scripts/alpha-db');
const grantsTool = require('../../scripts/db-role-grants.js');
const { genesisLab, REPOSITORY } = require('../helpers/genesis-stack');
const { tlsBridge } = require('../helpers/pg-tls-bridge');
const { BASELINE, END_SESSIONS, NATIVE_GRANTS_042, SEEDED, identities, seed } = require('../helpers/populated-042');

const execute = promisify(execFile);
const ROOT = path.resolve(__dirname, '../..');
const TAG = crypto.randomBytes(6).toString('hex');
const ROLES = Object.fromEntries(['owner', 'runtime', 'reader', 'writer'].map(role => [role, `nv_recovery_${role}_${TAG}`]));
const [LIVE, RESTORED] = [`nv_recovery_live_${TAG}`, `nv_recovery_restored_${TAG}`];
const quiet = { info() {} };
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const fileSha256 = file => sha256(fs.readFileSync(file));

/* The catalog as text: what a schema is, beside its rows and who may touch them. */
const CATALOG = `
  SELECT 'relation ' || c.relname || ' ' || c.relkind::text || ' ' || c.relrowsecurity || ' ' || c.relforcerowsecurity AS line
    FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
  UNION ALL SELECT 'column ' || c.relname || '.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull || ' ' || coalesce(pg_get_expr(d.adbin, d.adrelid), '')
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm') AND a.attnum > 0 AND NOT a.attisdropped
  UNION ALL SELECT 'constraint ' || conrelid::regclass || ' ' || conname || ' ' || convalidated || ' ' || pg_get_constraintdef(oid)
    FROM pg_constraint WHERE connamespace = 'public'::regnamespace AND conrelid <> 0
  UNION ALL SELECT 'index ' || pg_get_indexdef(i.indexrelid) FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid WHERE c.relnamespace = 'public'::regnamespace
  UNION ALL SELECT 'policy ' || to_jsonb(p)::text FROM pg_policies p WHERE p.schemaname = 'public'
  UNION ALL SELECT 'trigger ' || t.tgenabled::text || ' ' || pg_get_triggerdef(t.oid) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
    WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal
  UNION ALL SELECT 'function ' || pg_get_functiondef(p.oid) FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f'
  UNION ALL SELECT 'view ' || c.relname || ' ' || pg_get_viewdef(c.oid) FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('v', 'm')`;

/* Who holds what in the database: on relations, columns, functions, the schema, the database, and on what is made later. */
const PRIVILEGES = `
  SELECT held.what, CASE held.grantee WHEN 0 THEN 'PUBLIC' ELSE held.grantee::regrole::text END AS grantee, held.privilege_type AS privilege, held.is_grantable AS grantable FROM (
    SELECT 'relation ' || c.relname AS what, a.* FROM pg_class c, aclexplode(coalesce(c.relacl, acldefault(CASE c.relkind WHEN 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))) a
      WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
    UNION ALL SELECT 'column ' || t.attrelid::regclass || '.' || t.attname, a.* FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid, aclexplode(t.attacl) a WHERE c.relnamespace = 'public'::regnamespace
    UNION ALL SELECT 'function ' || p.oid::regprocedure, a.* FROM pg_proc p, aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a WHERE p.pronamespace = 'public'::regnamespace
    UNION ALL SELECT 'schema', a.* FROM pg_namespace n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a WHERE n.nspname = 'public'
    UNION ALL SELECT 'database', a.* FROM pg_database d, aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a WHERE d.datname = current_database()
    UNION ALL SELECT 'default ' || d.defaclobjtype::text || ' of ' || d.defaclrole::regrole, a.* FROM pg_default_acl d, aclexplode(d.defaclacl) a) held
  ORDER BY 1, 2, 3`;

const rowsOf = async (client, sql, values) => (await client.query(sql, values)).rows;
const tablesOf = async client => (await rowsOf(client, `SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') ORDER BY relname COLLATE "C"`)).map(row => row.relname);

/* What a database is, to be compared: its rows by table, its record of migrations, its catalog, its privileges by role. */
async function fingerprint(client) {
  await client.query(`SET TimeZone = 'UTC'`);
  const tables = {};
  for (const table of await tablesOf(client)) {
    const [{ rows, digest }] = await rowsOf(client, `SELECT count(*)::int AS rows, encode(sha256(convert_to(coalesce(string_agg(line, E'\\n' ORDER BY line COLLATE "C"), ''), 'UTF8')), 'hex') AS digest
      FROM (SELECT to_jsonb(t)::text AS line FROM public."${table}" t) held`);
    tables[table] = `${rows} rows, sha256 ${digest}`;
  }
  const privileges = {};
  for (const { what, grantee, privilege, grantable } of await rowsOf(client, PRIVILEGES)) (privileges[grantee] ||= []).push(`${privilege}${grantable ? ' with grant option' : ''} on ${what}`);
  return {
    tables, privileges,
    migrations: await rowsOf(client, 'SELECT migration_id, checksum FROM nv_schema_migrations ORDER BY migration_id'),
    /* PostgreSQL writes "x BETWEEN a AND b AND c" back with one pair of brackets fewer each time it reads it, so a constraint is compared without its brackets. */
    catalog: (await rowsOf(client, CATALOG)).map(({ line }) => (line.startsWith('constraint ') ? line.replace(/[()]/g, '') : line)).sort()
  };
}

/*
 * What the migrated database holds that the restored one does not: rows made
 * since the backup; rows changed since; rows removed since, which are back;
 * and rows of the tables the backup's schema has none of.
 */
async function sinceTheBackup(live, restored) {
  const lost = { made: {}, changed: {}, removed: {}, newTables: {} };
  const known = await tablesOf(restored);
  for (const client of [live, restored]) await client.query(`SET TimeZone = 'UTC'`);
  for (const table of (await tablesOf(live)).filter(name => name !== 'nv_schema_migrations')) {
    if (!known.includes(table)) {
      const [{ n }] = await rowsOf(live, `SELECT count(*)::int AS n FROM public."${table}"`);
      if (n) lost.newTables[table] = n;
      continue;
    }
    const columns = (await rowsOf(restored, 'SELECT attname FROM pg_attribute WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped', [`public."${table}"`])).map(row => row.attname);
    const key = (await rowsOf(restored, `SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
      WHERE i.indrelid = $1::regclass AND i.indisprimary ORDER BY 1`, [`public."${table}"`])).map(row => row.attname);
    assert(key.length, `${table} has a primary key`);
    const read = async client => new Map((await rowsOf(client, `SELECT to_jsonb(t) AS row FROM public."${table}" t`)).map(({ row }) =>
      [JSON.stringify(key.map(name => row[name])), JSON.stringify(columns.map(name => row[name]))]));
    const [now, then] = [await read(live), await read(restored)];
    const count = (what, n) => { if (n) lost[what][table] = n; };
    count('made', [...now.keys()].filter(one => !then.has(one)).length);
    count('changed', [...now].filter(([one, row]) => then.has(one) && then.get(one) !== row).length);
    count('removed', [...then.keys()].filter(one => !now.has(one)).length);
  }
  return lost;
}

/*
 * The release to go back to, as a checkout: the commit it is at, its migrations byte for byte this one's first 42, and its archive built twice to the same bytes.
 * Its plane is built again from it, which takes a moment when it is already that commit's: git does not say when a program is another commit's.
 */
function fallbackRelease(checkout, baseline, work) {
  const root = path.resolve(checkout);
  const git = (...args) => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8' }).trim();
  assert.equal(git('status', '--porcelain', '--untracked-files=no'), '', 'the checkout to go back to has no change of its own');
  const theirs = loadMigrations(path.join(root, 'db/migrations'));
  assert.equal(theirs.at(-1).id, BASELINE, 'this rehearsal goes back to a release at that migration and to no other: for another, move the baseline (test/helpers/populated-042.js)');
  execFileSync('cargo', ['build', '--release', '--locked', '-p', 'nv-control-plane'], { cwd: root, env: { ...process.env, CARGO_TARGET_DIR: path.join(root, 'target') }, stdio: 'inherit' });
  assert.deepEqual(theirs.map(({ id, checksum }) => [id, checksum]), baseline.map(({ id, checksum }) => [id, checksum]), 'its migrations are this release\'s first ones, unchanged');
  const archives = ['a', 'b'].map(name => {
    const directory = path.join(work, `archive-${name}`);
    fs.mkdirSync(directory);
    execFileSync(process.execPath, [path.join(root, 'scripts/package-release.js'), directory], { cwd: root, stdio: 'ignore' });
    return fileSha256(path.join(directory, fs.readdirSync(directory).find(file => file.endsWith('.zip'))));
  });
  assert.equal(archives[0], archives[1], 'its archive is built twice to the same bytes');
  return { root, record: { commit: git('rev-parse', 'HEAD'), latest: theirs.at(-1).id, archiveSha256: archives[0], rebuildEqual: true,
    planeSha256: fileSha256(path.join(root, 'target/release/nv-control-plane')) } };
}

async function main(argv = process.argv.slice(2)) {
  assert(argv.length === 0 || (argv.length === 2 && argv[0] === '--fallback'), 'Usage: recovery-rehearsal.js [--fallback <checkout>]');
  assert(process.env.NV_TEST_DATABASE_URL, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
  const adminUrl = new URL(process.env.NV_TEST_DATABASE_URL);
  assert(['localhost', '127.0.0.1'].includes(adminUrl.hostname), 'The rehearsal requires a disposable loopback PostgreSQL server');

  const migrations = loadMigrations(path.join(ROOT, 'db/migrations'));
  const baseline = migrations.slice(0, migrations.findIndex(({ id }) => id === BASELINE) + 1);
  const latest = migrations.at(-1).id;
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-recovery-'));
  fs.chmodSync(work, 0o711);
  const passwords = Object.fromEntries(Object.keys(ROLES).map(role => [role, crypto.randomBytes(24).toString('hex')]));
  const local = (database, role) => {
    const url = new URL(adminUrl);
    url.pathname = `/${database}`;
    if (role) Object.assign(url, { username: ROLES[role], password: passwords[role] });
    url.searchParams.set('sslmode', 'disable');
    return url.toString();
  };
  const on = async (url, run) => {
    const client = new Client({ connectionString: url, connectionTimeoutMillis: 5000 });
    await client.connect();
    try { return await run(client); } finally { await client.end(); }
  };
  /* Run by the owner in one transaction, as psql --single-transaction does. */
  const statements = (database, lines) => on(local(database, 'owner'), async client => {
    await client.query('BEGIN');
    for (const line of lines) await client.query(line);
    await client.query('COMMIT');
  });
  const timingsMs = {};
  const timed = async (name, run) => {
    const from = performance.now();
    try { return await run(); } finally { timingsMs[name] = Math.round(performance.now() - from); }
  };
  const step = name => process.stderr.write(`rehearsal: ${name}\n`);
  let bridge;
  let lab;
  try {
    const before = argv.length ? fallbackRelease(argv[1], baseline, work) : null;
    const theirGrants = before ? require(path.join(before.root, 'scripts/db-role-grants.js')) : grantsTool;
    /* What the release at 042 gives its three roles: its own tool's statements for the server's, and the plane's two lists. */
    const grantAt042 = async database => {
      await statements(database, [...(await theirGrants.main(['statements', ROLES.runtime, ROLES.owner, database])).statements,
        ...['reader', 'writer'].flatMap(role => NATIVE_GRANTS_042[role].map(grant => `${grant} ${ROLES[role]}`))]);
      const held = await theirGrants.main(['check'], { DATABASE_URL: local(database, 'runtime') });
      assert.deepEqual([held.ok, held.excess, held.missing], [true, [], []], 'the server\'s role holds what that release needs, and no more');
    };
    const makeDatabase = async name => {
      await on(adminUrl.toString(), admin => admin.query(`CREATE DATABASE ${name} OWNER ${ROLES.owner}`));
      await statements(name, [`REVOKE TEMPORARY ON DATABASE ${name} FROM PUBLIC`]);
    };

    /* 1. A deployment at 042. */
    step('a populated database at 042');
    await on(adminUrl.toString(), admin => admin.query(`CREATE ROLE ${ROLES.owner} LOGIN PASSWORD '${passwords.owner}' NOSUPERUSER CREATEROLE`));
    const at042 = path.join(work, 'migrations-042');
    fs.mkdirSync(at042);
    for (const migration of baseline) fs.writeFileSync(path.join(at042, migration.file), migration.sql);
    await makeDatabase(LIVE);
    await statements(LIVE, ['runtime', 'reader', 'writer'].map(role =>
      `CREATE ROLE ${ROLES[role]} LOGIN PASSWORD '${passwords[role]}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`));
    await on(local(LIVE, 'owner'), client => runMigrations(client, { directory: at042, logger: quiet }));
    await grantAt042(LIVE);
    const addresses = database => Object.fromEntries(['runtime', 'reader', 'writer'].map(role => [role, local(database, role)]));
    const people = {};
    if (before) {
      lab = await genesisLab({ work: fs.mkdtempSync(path.join(work, 'lab-')), simulator: path.join(ROOT, 'target/release/nv-github-sim') });
      const stack = await lab.run(before.root, addresses(LIVE));
      assert(!stack.refused, `the release before runs on its own database:\n${stack.said().slice(-3000)}`);
      assert.deepEqual([stack.ready.status, stack.ready.body.migration], [200, BASELINE]);
      [people.owner, people.other] = [await lab.signIn('user_recoveryOwner'), await lab.signIn('user_recoveryOther')];
      people.asset = await lab.connect(people.owner);
      people.scan = await lab.scan(people.owner, people.asset);
      const findings = lab.well(await lab.ask(`/api/code-security/v1/findings?assetId=${people.asset}`, { cookie: people.owner }), 'the findings').tracked;
      assert(findings.length >= 1, 'the scan found something');
      people.decisions = `/api/code-security/v1/assets/${people.asset}/findings/${findings[0].findingId}/decisions`;
      lab.well(await lab.ask(people.decisions, { method: 'POST', cookie: people.owner, body: { disposition: 'false_positive', reason: 'Synthetic: decided before the upgrade.' } }), 'a decision', 201);
      await stack.stop();
    }
    /* Another tenant's day, with scans in every state; the plane is stopped, so the lease it left has lapsed. */
    const f = identities();
    await on(local(LIVE), async client => {
      await seed(client, f);
      await client.query(`UPDATE nv_code_scans SET lease_expires_at = now() - interval '1 minute' WHERE scan_id = $1`, [f.leased]);
      /* And a session of each kind an account's is not: an invited tester's, and the provider's. */
      await client.query(`INSERT INTO nv_alpha_invites(invite_id, secret_digest, tester_label, repository_scopes, terms_version, expires_at, redeemed_at)
        VALUES (repeat('i', 24), repeat('0', 64), 'Synthetic tester', ARRAY['fixture-org/service'], '2026-01-01', now() + interval '7 days', now())`);
      await client.query(`INSERT INTO nv_alpha_testers(tester_id, invite_id, tester_label, repository_scopes, terms_version, terms_accepted_at)
        VALUES ($1, repeat('i', 24), 'Synthetic tester', ARRAY['fixture-org/service'], '2026-01-01', now())`, [f.owner]);
      await client.query(`INSERT INTO nv_alpha_sessions(session_id, tester_id, expires_at) VALUES (repeat('s', 43), $1, now() + interval '1 day')`, [f.owner]);
      await client.query(`INSERT INTO nv_sessions(sid, data) VALUES ('synthetic', '{}')`);
    });
    const original = await on(local(LIVE), fingerprint);
    for (const [table, rows] of Object.entries(SEEDED)) assert(Number.parseInt(original.tables[table], 10) >= rows, `${table} holds the seed's rows`);
    assert.equal(original.migrations.length, baseline.length);

    /* 2. Before the upgrade: the plane is fenced and stopped, and the backup is taken, verified, and opened by no key but its own. */
    step('fence, back up, verify');
    await statements(LIVE, [`GRANT SELECT ON nv_schema_migrations TO ${ROLES.reader}, ${ROLES.writer}`]);
    const custody = fs.mkdtempSync(path.join(work, 'custody-'));
    bridge = await tlsBridge(adminUrl, custody);
    const secured = database => {
      const url = new URL(local(database, 'owner'));
      url.hostname = '127.0.0.1';
      url.port = String(bridge.port);
      url.search = '?sslmode=verify-full';
      return url.toString();
    };
    const key = crypto.randomBytes(32).toString('base64');
    const operator = { PATH: process.env.PATH, PGSSLROOTCERT: bridge.cert, DATABASE_URL: secured(LIVE), NV_BACKUP_KEY_BASE64: key };
    const alphaDb = async (args, env = operator) => {
      try {
        const { stdout } = await execute(process.execPath, [path.join(ROOT, 'scripts/alpha-db.js'), ...args], { cwd: ROOT, env, timeout: 120_000, maxBuffer: 1024 * 1024 });
        return JSON.parse(stdout);
      } catch (error) { throw new Error(error.stderr || error.message); }
    };
    const backup = await timed('backup', () => alphaDb(['backup', '--output-dir', path.join(work, 'backup')]));
    assert.equal(backup.schemaVersion, BASELINE);
    const named = ['--backup', backup.backupPath, '--manifest', backup.manifestPath];
    await timed('verify', () => alphaDb(['verify', ...named]));
    await assert.rejects(alphaDb(['verify', ...named], { ...operator, NV_BACKUP_KEY_BASE64: crypto.randomBytes(32).toString('base64') }), /authentic|decrypt|Unsupported state/i);
    const kept = fs.readdirSync(path.dirname(backup.backupPath)).map(name => fs.readFileSync(path.join(path.dirname(backup.backupPath), name)));
    assert(kept.length === 2 && kept.every(bytes => !bytes.includes(key) && !bytes.includes(Buffer.from(key, 'base64')) && !bytes.includes('nv_code_finding_decisions')),
      'what is kept is the encrypted dump and its manifest: no key, and nothing of the dump in the clear');

    /* 3. The upgrade, as an operator does it: refused while another role would be given the new tables, then applied; then this release's grants. */
    step(`migrate to ${latest}`);
    const upgrade = () => alphaDb(['migrate', '--backup-manifest', backup.manifestPath]);
    let applied;
    try { applied = await timed('migrate', upgrade); } catch (refusal) {
      const revokes = String(refusal.message).match(/ALTER DEFAULT PRIVILEGES[^;.]*/g);
      assert(before && revokes, refusal.message);
      await statements(LIVE, revokes);
      applied = await timed('migrate', upgrade);
    }
    assert.deepEqual(applied.applied, migrations.slice(baseline.length).map(({ id }) => id));
    await statements(LIVE, [...(await grantsTool.main(['statements', ROLES.runtime, ROLES.owner, LIVE])).statements,
      ...(await grantsTool.main(['native', ROLES.reader, ROLES.writer])).statements]);
    assert.equal((await grantsTool.main(['check'], { DATABASE_URL: local(LIVE, 'runtime') })).ok, true);

    /* 4. This release writes to it, and is then declared failed. */
    step('writes after the upgrade');
    if (before) {
      const stack = await lab.run(ROOT, addresses(LIVE));
      assert(!stack.refused, `this release runs on the migrated database:\n${stack.said().slice(-3000)}`);
      assert.deepEqual([stack.ready.status, stack.ready.body.migration], [200, latest]);
      people.late = await lab.signIn('user_recoveryLate');
      lab.well(await lab.ask(people.decisions, { method: 'POST', cookie: people.owner, body: { disposition: 'open', reason: 'Synthetic: opened again after the upgrade.' } }), 'a decision after the upgrade', 201);
      assert(JSON.stringify(await lab.scan(people.owner, people.asset)).includes('"succeeded"'), 'this release scans');
      await stack.stop();
    } else await on(local(LIVE), async client => {
      const [{ principal_id: principal }] = await rowsOf(client, 'INSERT INTO nv_identity_principals(principal_id) VALUES (gen_random_uuid()) RETURNING principal_id');
      await client.query(`INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) VALUES (gen_random_uuid(), 'personal', $1)`, [principal]);
      await client.query(`INSERT INTO nv_code_finding_decisions(decision_id, workspace_id, asset_id, finding_id, disposition, reason, decided_by, decided_at, idempotency_key)
        VALUES (gen_random_uuid(), $1, $2, 'fp-query-from-request', 'false_positive', 'Written after the upgrade.', $3, now(), 'decision-0002')`, [f.workspace, f.service, f.owner]);
      await client.query(`UPDATE nv_asset_repositories SET full_name = 'fixture-org/renamed' WHERE asset_id = $1`, [f.worker]);
    });

    /* 5. Two ways that are not a way back. */
    step('the release before is refused the migrated database, and so is a restore over it');
    const migrated = await on(local(LIVE), fingerprint);
    const seen = await on(local(LIVE), client => verifyMigrations(client, { directory: at042 }));
    assert.deepEqual([seen.ok, seen.unknown], [false, applied.applied], 'the release before finds migrations it does not know');
    let rollbackAlone = 'the record of migrations is ahead of it';
    if (before) {
      const stack = await lab.run(before.root, addresses(LIVE));
      if (!stack.refused) { await stack.stop(); assert.equal(stack.ready.status, 503, JSON.stringify(stack.ready)); }
      rollbackAlone = stack.refused ? 'its stack stops at start' : 'its server answers 503';
    }
    const declared = { NEON_API_KEY: 'local-adapter-only', NV_COHORT_NEON_PROJECT_ID: 'local-project', NV_COHORT_NEON_BRANCH_ID: 'br-local-source', NV_RESTORE_NEON_PROJECT_ID: 'local-project',
      NV_RESTORE_NEON_BRANCH_ID: 'br-local-restore', NV_RESTORE_TARGET_KIND: 'isolated-neon-branch', NV_RESTORE_TARGET_FINGERPRINT: '0'.repeat(64) };
    const restoreInto = database => restoreCommand({ backup: backup.backupPath, manifest: backup.manifestPath },
      { ...operator, ...declared, NV_RESTORE_DATABASE_URL: secured(database) }, {
        /* Only the provider's ownership check is replaced, by one that allows the two databases made here. */
        async assertIsolatedRestoreTargetImpl(_source, target) { assert([secured(LIVE), secured(RESTORED)].includes(target)); },
        printResultImpl() {}
      });
    /* Refused for being the source. One that is only further on is database-restore.js's case. */
    await assert.rejects(restoreInto(LIVE), /the target is the database this backup was taken from/);
    assert.deepEqual(await on(local(LIVE), fingerprint), migrated, 'neither changed a thing in it');

    /* 6. The way back: a new database, the backup, that release's grants, its check. The migrated one is kept as it is. */
    step('restore into a new database');
    const recovering = performance.now();
    await makeDatabase(RESTORED);
    await timed('restore', () => restoreInto(RESTORED));
    await timed('grants', () => grantAt042(RESTORED));
    timingsMs.recoveryToDatabase = Math.round(performance.now() - recovering);
    const restored = await on(local(RESTORED), fingerprint);
    for (const part of ['migrations', 'tables', 'catalog', 'privileges']) assert.deepEqual(restored[part], original[part], `the restored database's ${part} are the original's`);

    /* The comparison sees what it is for: each of these is made, seen, and undone. */
    for (const [what, part, change] of [
      ['a row changed', 'tables', `UPDATE nv_asset_repositories SET full_name = full_name || '-x' WHERE asset_id = '${f.service}'`],
      ['a table missing', 'tables', 'DROP TABLE nv_code_finding_decisions CASCADE'],
      ['a grant left out', 'privileges', `REVOKE INSERT ON nv_code_scan_findings FROM ${ROLES.writer}`],
      ['a grant too many', 'privileges', `GRANT TRUNCATE ON nv_sessions TO ${ROLES.runtime}`]
    ]) await on(local(RESTORED), async client => {
      await client.query('BEGIN');
      await client.query(change);
      const now = await fingerprint(client);
      await client.query('ROLLBACK');
      assert.notDeepEqual(now[part], original[part], `${what} is seen`);
    });

    /* 7. What the way back costs, read while both databases stand. */
    const lost = await on(local(LIVE), live => on(local(RESTORED), then => sinceTheBackup(live, then)));
    assert(lost.made.nv_code_finding_decisions >= 1 && lost.made.nv_identity_principals >= 1, `what was written after the backup is not in it: ${JSON.stringify(lost)}`);

    /*
     * 8. The release before, on the database it is given back: the same accounts, the same record, and work done anew.
     * A session signed out of since the backup is open again in it, so every session of each kind is ended before anything is started.
     */
    let fallbackApp = 'not run';
    const open = () => on(local(RESTORED), async client => (await rowsOf(client, `SELECT (SELECT count(*) FROM nv_account_sessions)::int AS accounts,
      (SELECT count(*) FROM nv_sessions)::int AS provider, (SELECT count(*) FROM nv_alpha_sessions WHERE revoked_at IS NULL)::int AS testers`))[0]);
    const reopened = await open();
    assert(reopened.provider >= 1 && reopened.testers >= 1 && (!before || reopened.accounts >= 1), `the backup brings sessions back: ${JSON.stringify(reopened)}`);
    await statements(RESTORED, END_SESSIONS);
    assert.deepEqual(await open(), { accounts: 0, provider: 0, testers: 0 }, 'every session is ended');
    if (before) {
      step('the release before, on the restored database');
      const stack = await timed('applicationReady', () => lab.run(before.root, addresses(RESTORED)));
      timingsMs.recoveryToApplication = timingsMs.recoveryToDatabase + timingsMs.applicationReady;
      assert(!stack.refused, `the release before runs on the restored database:\n${stack.said().slice(-3000)}`);
      assert.deepEqual([stack.ready.status, stack.ready.body.migration], [200, BASELINE]);
      const [, scanId] = /"scanId":"([0-9a-f-]{36})"/.exec(JSON.stringify(people.scan));
      for (const cookie of [people.owner, people.late]) assert.equal((await lab.ask('/api/assets/v1/overview', { cookie })).status, 401, 'a session made before the way back is over');
      [people.owner, people.other] = [await lab.signIn('user_recoveryOwner'), await lab.signIn('user_recoveryOther')];
      const read = lab.well(await lab.ask(`/api/code-security/v1/scans/${scanId}`, { cookie: people.owner }), 'the scan made before the upgrade, for the account that asked for it');
      assert.deepEqual(read, people.scan, 'the scan reads as it did');
      assert.deepEqual(lab.well(await lab.ask(people.decisions, { cookie: people.owner }), 'the decisions').decisions.map(one => one.disposition), ['false_positive'],
        'the decision before the backup stands, and the one after it is gone');
      assert.equal((await lab.ask(`/api/code-security/v1/scans/${scanId}`, { cookie: people.other })).status, 404, 'another workspace is told nothing of it');
      assert(JSON.stringify(lab.well(await lab.ask('/api/assets/v1/overview', { cookie: people.owner }), 'the assets')).includes(REPOSITORY));
      assert(JSON.stringify(await lab.scan(people.owner, people.asset)).includes('"succeeded"'), 'it scans');
      await stack.stop();
      fallbackApp = 'ran on the restored database';
    }

    const outside = lab ? lab.outside() : null;
    assert.equal(outside ?? 0, 0, 'nothing was sent off this machine');
    assert(!lab || !lab.environment.some(name => /BACKUP/.test(name)), 'the application is not given the backup\'s key');
    const serverVersion = await on(adminUrl.toString(), async admin => (await admin.query('SHOW server_version')).rows[0].server_version);
    console.log(JSON.stringify({
      ok: true, hosted: false, mode: before ? 'database and application' : 'database', serverVersion, pgDump: execFileSync('pg_dump', ['--version'], { encoding: 'utf8' }).trim(),
      release: { latest }, fallback: before ? before.record : { latest: BASELINE }, fallbackApp,
      backup: { schemaVersion: backup.schemaVersion, sizeBytes: backup.sizeBytes, plaintextSha256: backup.plaintextSha256, ciphertextSha256: backup.ciphertextSha256,
        manifestSha256: fileSha256(backup.manifestPath), wrongKeyRefused: true },
      upgrade: { applied: applied.applied.length }, notAWayBack: { rollbackAlone, restoreOverTheMigrated: 'refused, nothing changed' },
      restored: { tables: Object.keys(original.tables).length, rows: Object.values(original.tables).reduce((sum, line) => sum + Number.parseInt(line, 10), 0),
        catalogSha256: sha256(original.catalog.join('\n')), rolesCompared: Object.keys(original.privileges).length, comparisonTriedOn: 4 },
      sinceTheBackup: lost, timingsMs, sentOffTheMachine: outside
    }));
  } finally {
    if (lab) await lab.release();
    if (bridge) await bridge.close();
    await on(adminUrl.toString(), async admin => {
      for (const name of [RESTORED, LIVE]) await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      for (const role of ['runtime', 'reader', 'writer', 'owner']) await admin.query(`DROP ROLE IF EXISTS ${ROLES[role]}`);
    });
    fs.rmSync(work, { recursive: true, force: true });
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
