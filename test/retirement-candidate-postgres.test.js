'use strict';

/*
 * The candidate that would drop the earlier product's 57 tables
 * (db/candidates/retire_earlier_product.sql), on a real PostgreSQL. Nothing
 * applies it but this test, on databases of its own: it is held to today's
 * schema so that it is there when the owner of a database decides.
 *
 *  1. From 042, 055, 059 and 062, with a row in every table that can hold one
 *     and with none, it leaves one catalog, the one the plan says, and a
 *     receipt of each table that had rows.
 *  2. It refuses, and then nothing is changed: rows that nobody acknowledged,
 *     another count, another digest, a table left out, a row that came, went or
 *     changed since the export, work that has not ended, hooks that nobody said
 *     are gone. A refusal names tables and counts and nothing that is in them.
 *  3. The export that makes the acknowledgement, as an operator runs it: sealed
 *     files for their owner alone, no row said or written in the clear, what
 *     holds secrets or a person's data counted only, and read back without a
 *     database.
 *  4. Afterwards accounts live as before, under this release's grants.
 *
 * Every account, key and row here is made up.
 */
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const { runMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { readRuntimeStanding, runtimeDifferences } = require('../apps/api/src/platform/persistence/role-grants.ts');
const { SingleUseStore } = require('../apps/api/src/platform/rate-limit/single-use-store.ts');
const { accountScopeKey, createAccountSessions, createIdentityDirectory } = require('../apps/api/src/modules/identity-access/index.ts');
const { COUNTS, DIGEST, ROWS, acknowledgementOf } = require('../scripts/retired-tables.js');
const { DIRECTORY, deployment, on, oneOf, quiet, upTo } = require('./helpers/deployment-database');
const { disposableDatabase } = require('./helpers/disposable-database');
const { NEVER_HELD, earlierContents, earlierTables, seedEarlier } = require('./helpers/earlier-rows');
const { tlsBridge } = require('./helpers/pg-tls-bridge');
const { catalogDifferences, catalogOf } = require('./helpers/schema-catalog');

const root = path.join(__dirname, '..');
const CANDIDATE = fs.readFileSync(path.join(root, 'db/candidates/retire_earlier_product.sql'), 'utf8');
const TABLES = [...Object.keys(ROWS), ...COUNTS];
const signed = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/earlier-chains.json'), 'utf8'));
const refusedAs = (code, pattern) => error => { assert.equal(error.code, code, error.message); if (pattern) assert.match(String(error.message), pattern); return true; };

/* The candidate in one transaction, with what an operator acknowledged, as a runner would apply it. */
async function apply(client, acknowledged = null) {
  await client.query('BEGIN');
  try {
    if (acknowledged) await client.query(`SELECT set_config('nv.retirement', $1, true)`, [JSON.stringify(acknowledged)]);
    await client.query(CANDIDATE);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  }
}

/* What an export says of the tables now, with the words that a person adds. */
async function acknowledgement(client) {
  const tables = {};
  await client.query(`SET TimeZone = 'UTC'`);
  for (const table of TABLES) [tables[table]] = (await client.query(DIGEST(table))).rows;
  return { ...acknowledgementOf(tables, 'e'.repeat(64)), confirm: 'DROP THE EARLIER PRODUCT', hooksRemoved: 'yes' };
}

const shapeOf = async client => (await client.query(`SELECT
  (SELECT count(*)::int FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r') AS tables,
  (SELECT count(*)::int FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'v') AS views,
  (SELECT count(*)::int FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'S') AS sequences,
  (SELECT count(*)::int FROM pg_proc WHERE pronamespace = 'public'::regnamespace) AS functions,
  (SELECT count(*)::int FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal) AS triggers`)).rows[0];

async function oneCatalog() {
  const databases = [];
  let expected = null;
  try {
    for (const [from, options, full] of [['new', null, false], ['042', {}, true], ['042', {}, false], ['055', {}, true], ['055', { baseline: true }, true], ['059', {}, true], ['059', {}, false], ['new', null, true]]) {
      const one = await disposableDatabase('retire_from');
      databases.push(one);
      await on(one.url, async client => {
        const what = `${from}${options?.baseline ? ' by the baseline' : ''}, ${full ? 'full' : 'empty'}`;
        if (options) await runMigrations(client, { directory: upTo(from, options), logger: quiet });
        else await runMigrations(client, { directory: DIRECTORY, logger: quiet });
        if (full) await seedEarlier(client);
        /* What is counted before the upgrade is what the candidate finds after it: no migration since touches one of them. */
        const said = full ? await acknowledgement(client) : null;
        await runMigrations(client, { directory: DIRECTORY, logger: quiet });
        await client.query(`SET TimeZone = 'Asia/Kolkata'`);
        await apply(client, said);
        assert.deepEqual(await earlierTables(client), [], `${what}: none of them is left`);
        assert.deepEqual(await shapeOf(client), { tables: 63, views: 0, sequences: 1, functions: 23, triggers: 26 }, `${what}: as the plan says`);
        const catalog = await catalogOf(client);
        assert.deepEqual(catalogDifferences(expected ??= catalog, catalog), [], `${what}: one catalog, whatever was there`);
        assert.deepEqual((await client.query(`SELECT proname FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND NOT coalesce(proconfig::text, '') LIKE '%search_path=public, pg_temp%'`)).rows, []);
        const receipts = (await client.query(`SELECT actor, detail FROM nv_identity_events WHERE kind = 'schema.retired' ORDER BY detail->>'table' COLLATE "C"`)).rows;
        assert.deepEqual(receipts.map(({ detail }) => detail), Object.entries(said?.tables ?? {}).sort(([one], [other]) => (one < other ? -1 : 1))
          .map(([table, { rows, sha256 }]) => ({ table, rows, sha256, export: 'e'.repeat(64) })), `${what}: a receipt of each table that had rows`);
        assert(receipts.every(({ actor }) => actor === 'migration:retire_earlier_product'));
        assert.equal(receipts.length, full ? 56 : 0);
        if (full) await assert.rejects(client.query('DELETE FROM nv_identity_events'), /NV_IDENTITY_IMMUTABLE/, 'a receipt stays');
      });
    }
  } finally {
    for (const { drop } of databases) await drop();
  }
}

async function everyRefusal() {
  const database = await disposableDatabase('retire_refused');
  try {
    return await on(database.url, async client => {
      await runMigrations(client, { directory: DIRECTORY, logger: quiet });
      await seedEarlier(client);
      const said = await acknowledgement(client);
      const catalog = await catalogOf(client);
      const cases = [
        ['nobody acknowledged', null, null, /^NV_RETIREMENT_UNACKNOWLEDGED: nothing was dropped\. nv_sessions \(1 rows, not acknowledged\), /],
        ['a table is left out', word => { delete word.tables.nv_governance_audit; }, null, /dropped\. nv_governance_audit \(1 rows, not acknowledged\)$/],
        ['another count', word => { word.tables.nv_intelligence_events.rows = 4; }, null, /dropped\. nv_intelligence_events \(3 rows, not those acknowledged\)$/],
        ['a count as text', word => { word.tables.nv_intelligence_events.rows = '3'; }, null, /nv_intelligence_events \(3 rows, not those acknowledged\)$/],
        ['another digest', word => { word.tables.nv_webhooks.sha256 = '0'.repeat(64); }, null, /dropped\. nv_webhooks \(1 rows, not those acknowledged\)$/],
        ['rows acknowledged that never were', word => { word.tables.nv_alpha_audit_purge_authorizations = { rows: 1, sha256: '0'.repeat(64) }; }, null, /nv_alpha_audit_purge_authorizations \(0 rows, not those acknowledged\)$/],
        ['a row that came since', null, `INSERT INTO nv_security_state(identity_key) VALUES (repeat('9', 64))`, /dropped\. nv_security_state \(2 rows, not those acknowledged\)$/],
        ['a row that went since', null, 'DELETE FROM nv_security_state', /dropped\. nv_security_state \(0 rows, not those acknowledged\)$/],
        ['a row that changed since', null, `UPDATE nv_security_state SET state = '{}'`, /dropped\. nv_security_state \(1 rows, not those acknowledged\)$/],
        ['a scan is queued', 'again', `UPDATE nv_exposure_scans SET state = 'queued', coverage = 'unknown', finished_at = NULL`, /^NV_RETIREMENT_UNENDED: nothing was dropped\. Not ended: nv_exposure_scans \(1 queued or running\)$/],
        ['a cleanup is not verified', 'again', `INSERT INTO nv_alpha_cleanup_manifest(manifest_id, tester_id, identity_key, provider, resource_type, resource_key_hash)
            SELECT gen_random_uuid(), tester_id, identity_key, provider, 'temporary-branch', resource_key_hash FROM nv_alpha_cleanup_manifest;
          INSERT INTO nv_alpha_cleanup_tasks(cleanup_id, manifest_id, tester_id, identity_key, provider, resource_type, resource_key_hash)
            SELECT gen_random_uuid(), manifest_id, tester_id, identity_key, provider, resource_type, resource_key_hash FROM nv_alpha_cleanup_manifest WHERE resource_type = 'temporary-branch'`,
        /Not ended: nv_alpha_cleanup_tasks \(1 not verified\)$/],
        ['nobody said the hooks are gone', word => { delete word.hooksRemoved; }, null, /^NV_RETIREMENT_HOOKS: nothing was dropped\. 2 hooks may still stand/],
        ['another word', word => { word.confirm = 'yes'; }, null, /^NV_RETIREMENT_FORM: nothing was dropped/],
        ['no export named', word => { word.export = ''; }, null, /^NV_RETIREMENT_FORM/],
        ['another kind of thing', word => { word.schema = 'nv.retirement/2'; }, null, /^NV_RETIREMENT_FORM/],
        ['no tables', word => { word.tables = []; }, null, /^NV_RETIREMENT_FORM/]
      ];
      for (const [what, change, first, pattern] of cases) {
        /* What a case changes in the rows is undone with the case, so each stands alone. */
        await client.query('BEGIN');
        if (first) for (const statement of first.split(';\n')) await client.query(statement);
        const word = what === 'nobody acknowledged' ? null : change === 'again' ? await acknowledgement(client) : structuredClone(said);
        if (typeof change === 'function') change(word);
        await client.query('SAVEPOINT held');
        const before = (await client.query(`SELECT count(*)::int AS n FROM nv_identity_events`)).rows[0].n;
        if (word) await client.query(`SELECT set_config('nv.retirement', $1, true)`, [JSON.stringify(word)]);
        await assert.rejects(client.query(CANDIDATE), error => {
          assert.match(error.code, /^(55000|22023)$/, error.message);
          assert.match(error.message, pattern, what);
          assert.doesNotMatch(`${error.message} ${error.detail ?? ''} ${error.hint ?? ''} ${error.where ?? ''}`, /token-in-a-seal|fixture|Synthetic|5{64}|7{64}/, `${what}: nothing of a row is told`);
          return true;
        });
        await client.query('ROLLBACK TO SAVEPOINT held');
        assert.equal((await client.query(`SELECT count(*)::int AS n FROM nv_identity_events`)).rows[0].n, before);
        await client.query('ROLLBACK');
      }
      /* Applied as a runner applies it, a refusal leaves everything as it was. */
      const contents = await earlierContents(client);
      await assert.rejects(apply(client), /NV_RETIREMENT_UNACKNOWLEDGED/);
      await assert.rejects(apply(client, { ...said, hooksRemoved: 'no' }), /NV_RETIREMENT_HOOKS/);
      assert.deepEqual([catalogDifferences(catalog, await catalogOf(client)), await earlierContents(client)], [[], contents]);
      await apply(client, said);
      assert.deepEqual(await earlierTables(client), []);
      return cases.length;
    });
  } finally {
    await database.drop();
  }
}

async function theExport() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-retired-test-'));
  const database = await disposableDatabase('retire_export');
  let bridge;
  try {
    bridge = await tlsBridge(new URL(process.env.NV_TEST_DATABASE_URL), directory);
    const url = new URL(database.url);
    Object.assign(url, { hostname: '127.0.0.1', port: String(bridge.port), search: '?sslmode=verify-full' });
    const env = { PATH: process.env.PATH, TMPDIR: directory, PGSSLROOTCERT: bridge.cert, DATABASE_URL: url.toString(), NV_BACKUP_KEY_BASE64: crypto.randomBytes(32).toString('base64'), NV_RETIRED_KEYS_JSON: JSON.stringify(signed.secrets) };
    const tool = async (args, given = env) => {
      try { return (await promisify(execFile)(process.execPath, [path.join(root, 'scripts/alpha-db.js'), ...args], { cwd: root, env: given, timeout: 60_000 })).stdout; } catch (error) { throw new Error(error.stderr || error.message); }
    };
    await on(database.url, async client => {
      await runMigrations(client, { directory: upTo('042'), logger: quiet });
      await seedEarlier(client);
      /* And what the earlier release signed, beside the seed's rows, whose hashes are nobody's. */
      for (const table of ['nv_evidence_chain', 'nv_recovery_snapshots', 'nv_governance_policy_decisions', 'nv_governance_exports']) {
        for (const row of signed.rows[table]) await client.query(`INSERT INTO ${table} SELECT (jsonb_populate_record(NULL::${table}, $1)).*`, [{ ...row, ...(row.seq ? { seq: Number(row.seq) + 1000 } : {}) }]);
      }
    });
    const before = await on(database.url, earlierContents);
    const output = path.join(directory, 'out');
    const printed = await tool(['retired', '--output-dir', output]);
    assert.deepEqual(await on(database.url, earlierContents), before, 'an export changes nothing');
    const answer = JSON.parse(printed);
    const manifest = JSON.parse(fs.readFileSync(answer.manifestPath, 'utf8'));
    const acknowledged = JSON.parse(fs.readFileSync(answer.acknowledgementPath, 'utf8'));

    /* For its owner alone, sealed, and nothing of a row outside the seal: not in what is printed, nor in the names or the manifest. */
    const folder = path.dirname(answer.manifestPath);
    assert.equal(fs.statSync(folder).mode & 0o777, 0o700);
    const files = fs.readdirSync(folder).sort();
    assert.deepEqual(files, ['acknowledgement.json', 'manifest.json', ...Object.keys(ROWS).map(table => `${table}.jsonl.nvxenc`)].sort());
    for (const file of files) assert.equal(fs.statSync(path.join(folder, file)).mode & 0o777, 0o600, file);
    const inTheClear = [printed, ...files.map(file => fs.readFileSync(path.join(folder, file), 'latin1'))].join('\n');
    for (const word of ['token-in-a-seal', 'Synthetic', 'fixture/notes', 'receiver.example', '5'.repeat(64), '7'.repeat(64), 'README-1.md', ...Object.values(signed.secrets), env.NV_BACKUP_KEY_BASE64]) assert(!inTheClear.includes(word), `${word} is not in the clear`);
    assert.deepEqual(fs.readdirSync(directory).filter(name => name.startsWith('nvx-alpha-db-')), [], 'nor left behind');

    /* What is said of each table is what the candidate will find. */
    assert.deepEqual([manifest.schema, manifest.schemaVersion, answer.tablesWithRows, answer.tablesExported], ['nv.retired/1', '042_finding_decisions', 56, Object.keys(ROWS).length]);
    assert.deepEqual(manifest.open, { scansNotEnded: 0, cleanupsNotVerified: 0, hooksToRemove: 2 });
    for (const table of TABLES) {
      const entry = manifest.tables[table];
      assert.deepEqual([entry.rows, entry.kept, Boolean(entry.file)], [before[table].rows, ROWS[table] ? 'rows' : 'count', Boolean(ROWS[table])], table);
    }
    /* The seed's rows break their chains at once, and the earlier release's hold: each kind says both. */
    assert.deepEqual([answer.chains.evidenceChain.verified, answer.chains.evidenceChain.brokenAt.length], [5, 2]);
    assert.deepEqual([answer.chains.policyDecisions.verified, answer.chains.policyDecisions.brokenAt.length], [3, 1]);
    assert.deepEqual([answer.chains.governanceExports, answer.chains.snapshots], [{ records: 3, verified: 2 }, { records: 4, verified: 3 }]);

    /* Read back with no database, and with its rows left in the clear where that is asked. */
    const offline = { PATH: env.PATH, TMPDIR: directory, NV_BACKUP_KEY_BASE64: env.NV_BACKUP_KEY_BASE64, NV_RETIRED_KEYS_JSON: env.NV_RETIRED_KEYS_JSON };
    const opened = path.join(directory, 'opened');
    const verified = JSON.parse(await tool(['retired-verify', '--manifest', answer.manifestPath, '--output-dir', opened], offline));
    assert.deepEqual([verified.exportSha256, verified.tablesExported, verified.chains], [answer.exportSha256, Object.keys(ROWS).length, answer.chains]);
    const lines = table => fs.readFileSync(path.join(opened, `${table}.jsonl`), 'utf8').trimEnd().split('\n').map(line => JSON.parse(line));
    assert.deepEqual(lines('nv_webhooks').map(row => [row.provider_hook_id, row.repo, Object.hasOwn(row, 'secret_enc')]), [[901, 'notes', false]]);
    assert.deepEqual(lines('nv_governance_webhooks').map(row => Object.hasOwn(row, 'secret_salt')), [false]);
    for (const file of fs.readdirSync(opened)) assert.equal(fs.statSync(path.join(opened, file)).mode & 0o777, 0o600);

    /* Without the signing keys it says so; with another backup key, a changed file, a changed manifest or another kind of file it stops. */
    const unsigned = JSON.parse(await tool(['retired-verify', '--manifest', answer.manifestPath], { ...offline, NV_RETIRED_KEYS_JSON: '' }));
    assert(Object.values(unsigned.chains).every(({ verdict }) => verdict === 'not looked at: its key was not given'));
    await assert.rejects(tool(['retired-verify', '--manifest', answer.manifestPath], { ...offline, NV_BACKUP_KEY_BASE64: crypto.randomBytes(32).toString('base64') }), /integrity verification failed/);
    const other = path.join(directory, 'other');
    fs.cpSync(folder, other, { recursive: true });
    const changed = path.join(other, 'nv_evidence_chain.jsonl.nvxenc');
    const bytes = fs.readFileSync(changed);
    bytes[0] ^= 1;
    fs.writeFileSync(changed, bytes);
    await assert.rejects(tool(['retired-verify', '--manifest', path.join(other, 'manifest.json')], offline), /integrity verification failed/);
    for (const [edit, pattern] of [
      [entry => { entry.tables.nv_code_audits.rows = 2; }, /nv_code_audits is not what the manifest says: 1 rows for 2/],
      [entry => { entry.tables.nv_code_audits.sha256 = '0'.repeat(64); }, /nv_code_audits is not what the manifest says: the rows have another digest/],
      [entry => { entry.tables.nv_code_audits.file = '../../elsewhere'; }, /names a file that no export has/],
      [entry => { entry.schema = 'nv.retired/2'; }, /not the manifest of an export/]
    ]) {
      const copy = structuredClone(manifest);
      edit(copy);
      const beside = path.join(folder, `changed-${crypto.randomBytes(4).toString('hex')}.json`);
      fs.writeFileSync(beside, JSON.stringify(copy));
      await assert.rejects(tool(['retired-verify', '--manifest', beside], offline), pattern);
    }
    /* A sealed table is no backup: it opens no migration. */
    const table = path.join(folder, 'nv_code_audits.json');
    fs.writeFileSync(table, JSON.stringify({ ...manifest.tables.nv_code_audits.sealed, backupFile: 'nv_code_audits.jsonl.nvxenc' }));
    await assert.rejects(tool(['migrate', '--backup-manifest', table]), /a table of an export, and no backup/);

    /* The acknowledgement as it was written lets nothing go. With a person's two words it does, after the upgrade that lay between. */
    await on(database.url, async client => {
      await runMigrations(client, { directory: DIRECTORY, logger: quiet });
      await assert.rejects(apply(client, acknowledged), /NV_RETIREMENT_FORM/);
      await assert.rejects(apply(client, { ...acknowledged, confirm: 'DROP THE EARLIER PRODUCT' }), /NV_RETIREMENT_HOOKS/);
      await apply(client, { ...acknowledged, confirm: 'DROP THE EARLIER PRODUCT', hooksRemoved: 'yes' });
      assert.deepEqual((await client.query(`SELECT DISTINCT detail->>'export' AS export FROM nv_identity_events WHERE kind = 'schema.retired'`)).rows, [{ export: answer.exportSha256 }]);
    });
    await assert.rejects(tool(['retired', '--output-dir', output]), /does not exist/, 'and there is nothing left to export');
  } finally {
    if (bridge) await bridge.close();
    await database.drop();
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

async function accountsLiveOn() {
  await deployment('retire_roles', async ({ pools: { owner, runtime, reader, writer }, migrate, grant }) => {
    const [HISTORY, TESTER] = ['5'.repeat(64), '7'.repeat(64)];
    await oneOf(owner, client => seedEarlier(client, { key: HISTORY, testerKey: TESTER }));
    await migrate();
    await grant();
    await oneOf(owner, async client => apply(client, await acknowledgement(client)));
    assert.deepEqual(runtimeDifferences(await readRuntimeStanding(runtime)), { excess: [], missing: [] }, 'the server\'s role needs nothing new');
    await grant();
    assert.deepEqual(runtimeDifferences(await readRuntimeStanding(runtime)), { excess: [], missing: [] }, 'and this release\'s statements still run whole');
    for (const pool of [runtime, reader, writer]) for (const table of [...TABLES, 'nv_identity_actor_keys']) await assert.rejects(pool.query(`SELECT 1 FROM ${table}`), refusedAs('42P01'), table);

    const directory = createIdentityDirectory({ pool: () => runtime });
    const operator = createIdentityDirectory({ pool: () => owner });
    const sessions = createAccountSessions({ pool: () => runtime, directory, guards: new SingleUseStore({ pool: runtime }) });
    const authority = 'fixture-account.clerk.accounts.dev';
    const signIn = subject => sessions.signIn({
      token: `fixture.${crypto.randomBytes(24).toString('base64url')}.token`,
      signIn: { authority, subject, providerSession: `sess_${subject.slice(5)}`, issuedAt: Math.floor(Date.now() / 1000), tokenExpiresAt: Math.floor(Date.now() / 1000) + 60 }
    });
    const decided = { actor: 'fixture-operator', reason: 'decided after the earlier tables went' };
    const one = await signIn('user_fixtureAfter');
    const { principalId } = one.account;
    const key = accountScopeKey({ authority, subject: 'user_fixtureAfter' });
    await operator.setPrincipalStatus({ principalId, status: 'suspended', ...decided });
    assert.equal(await sessions.session(one.sessionValue), null);
    await operator.setPrincipalStatus({ principalId, status: 'active', ...decided });
    await operator.settleScope({ scopeKey: key, state: 'held', ...decided });
    await assert.rejects(signIn('user_fixtureAfter'), refusedAs('IDENTITY_SCOPE_HELD'));
    await operator.releaseScope({ scopeKey: key, principalId, ...decided });
    await operator.settleScope({ scopeKey: key, state: 'retired', ...decided });
    assert.deepEqual((await operator.describeScope(key)).rows, []);
    assert.deepEqual(await operator.purgeScope({ scopeKey: key, backup: 'fixture-backup', ...decided }), { scopeKey: key, removed: [] });
    await assert.rejects(directory.purgeScope({ scopeKey: key, backup: 'fixture-backup', ...decided }), refusedAs('42501'));
    await signIn('user_fixtureAfter');
    await operator.setPrincipalStatus({ principalId, status: 'closed', ...decided });
    assert.deepEqual((await owner.query(`SELECT count(*)::int AS n FROM nv_identity_scopes WHERE state = 'owned'`)).rows, [{ n: 0 }], 'a closure retires what the principal owned');
    await assert.rejects(signIn('user_fixtureAfter'), refusedAs('ACCOUNT_CLOSED'));
  });
}

async function main() {
  assert.equal(TABLES.length, 57);
  assert(COUNTS.includes(NEVER_HELD));
  await oneCatalog();
  const refusals = await everyRefusal();
  await theExport();
  await accountsLiveOn();
  console.log(`retirement candidate tests passed: one catalog of 63 tables from eight starts, ${refusals} refusals that changed nothing, an export read back without a database, and accounts that live on`);
}

main().catch(error => { console.error(error); process.exitCode = 1; });
