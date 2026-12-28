'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { MigrationMismatchError, loadMigrations, runMigrations, verifyMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');

const projectMigrations = loadMigrations(path.join(__dirname, '..', 'db', 'migrations'));
assert.strictEqual(projectMigrations.at(-1).id, '063_owner_read_policy');
assert.strictEqual(new Set(projectMigrations.map(item => item.id)).size, projectMigrations.length);


const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-migrations-'));
fs.writeFileSync(path.join(dir, '002_second.sql'), 'CREATE TABLE second(id int);\n');
fs.writeFileSync(path.join(dir, '001_first.sql'), 'CREATE TABLE first(id int);\n');
const migrations = loadMigrations(dir);
assert.deepStrictEqual(migrations.map(m => m.id), ['001_first', '002_second']);
assert(migrations.every(m => /^[0-9a-f]{64}$/.test(m.checksum)));

class FakeClient {
  /* `writers`: the native plane's tables (absent unless given) and what the count of its writers answers. */
  constructor(applied = new Map(), { recorded = true, writers = null, unfenced = [], defaults = [] } = {}) {
    this.applied = applied; this.calls = []; this.recorded = recorded; this.writers = writers;
    this.unfenced = unfenced; this.defaults = defaults;
  }
  async query(sql, params = []) {
    this.calls.push({ sql: String(sql), params });
    if (/to_regclass\('nv_schema_migrations'\)/.test(sql)) return { rows: [{ present: this.recorded }] };
    if (/to_regclass\('nv_code_scans'\)/.test(sql)) return { rows: [{ present: this.writers !== null }] };
    if (/AS leased/.test(sql)) return { rows: this.writers || [] };
    if (/AS writer FROM pg_roles/.test(sql)) return { rows: this.unfenced.map(writer => ({ writer })) };
    if (/FROM pg_default_acl/.test(sql)) return { rows: this.defaults };
    if (/SELECT migration_id, checksum/.test(sql)) {
      return { rows: [...this.applied].map(([migration_id, checksum]) => ({ migration_id, checksum })) };
    }
    if (/INSERT INTO nv_schema_migrations/.test(sql)) this.applied.set(params[0], params[1]);
    return { rows: [] };
  }
}

(async () => {
  const client = new FakeClient();
  const result = await runMigrations(client, { directory: dir, logger: { info() {} } });
  assert.deepStrictEqual(result.applied, ['001_first', '002_second']);
  assert(client.calls.some(c => /pg_advisory_lock/.test(c.sql)));
  assert(client.calls.some(c => /pg_advisory_unlock/.test(c.sql)));
  assert(client.calls.some(c => /CREATE TABLE first/.test(c.sql)));

  const second = new FakeClient(new Map(migrations.map(m => [m.id, m.checksum])));
  const unchanged = await runMigrations(second, { directory: dir, logger: { info() {} } });
  assert.deepStrictEqual(unchanged.applied, []);

  const changed = new FakeClient(new Map([['001_first', '0'.repeat(64)]]));
  await assert.rejects(
    () => runMigrations(changed, { directory: dir, logger: { info() {} } }),
    /checksum mismatch/i
  );
  assert(changed.calls.some(c => /pg_advisory_unlock/.test(c.sql)), 'lock must be released after failure');

  const verified = await verifyMigrations(
    new FakeClient(new Map(migrations.map(migration => [migration.id, migration.checksum]))),
    { directory: dir }
  );
  assert.deepStrictEqual(verified, {
    ok: true,
    expectedLatest: '002_second',
    missing: [],
    changed: [],
    unknown: []
  });
  assert(Object.isFrozen(verified));

  /*
   * Verifying reads and creates nothing: every statement it sends is a
   * SELECT, so a role that may define nothing can send them all. A store
   * with no migration record is one no migration was applied to, and the
   * record is not asked for when it is not there.
   */
  const reading = new FakeClient(new Map(migrations.map(migration => [migration.id, migration.checksum])));
  await verifyMigrations(reading, { directory: dir });
  assert.strictEqual(reading.calls.length, 2);
  for (const call of reading.calls) assert.match(call.sql.trim(), /^SELECT\b/, `the verifier sent ${call.sql.trim().slice(0, 40)}`);
  assert(!reading.calls.some(call => /\b(CREATE|ALTER|DROP|INSERT|UPDATE|DELETE|GRANT|LOCK)\b/i.test(call.sql)), 'the verifier changed something');
  const empty = new FakeClient(new Map([['001_first', migrations[0].checksum]]), { recorded: false });
  assert.deepStrictEqual(await verifyMigrations(empty, { directory: dir }), {
    ok: false, expectedLatest: '002_second', missing: ['001_first', '002_second'], changed: [], unknown: []
  });
  assert.deepStrictEqual(empty.calls.map(call => /to_regclass/.test(call.sql)), [true], 'a record that is not there is not read');

  const mismatch = await verifyMigrations(new FakeClient(new Map([
    ['001_first', '0'.repeat(64)],
    ['999_unknown', 'f'.repeat(64)]
  ])), { directory: dir });
  assert.deepStrictEqual(mismatch, {
    ok: false,
    expectedLatest: '002_second',
    missing: ['002_second'],
    changed: ['001_first'],
    unknown: ['999_unknown']
  });

  /*
   * Pending migrations are not applied while the native plane is at work: a
   * scan holding a live lease or a session of the plane refuses the run
   * before anything is applied, and so do counts that cannot be read. The
   * operator's override applies them; with nothing pending, nothing is asked.
   */
  const gateQuery = call => /AS leased/.test(call.sql);
  for (const [writers, refusal] of [
    [[{ leased: 1, sessions: 0 }], /1 leased scans, 0 plane sessions\): no plane is connected, so the leases end within a minute/],
    [[{ leased: 0, sessions: 2 }], /0 leased scans, 2 plane sessions\): stop the native plane/],
    [[{ leased: 1, sessions: 1 }], /1 leased scans, 1 plane sessions\): stop the native plane/],
    [[], /undefined leased scans.*stop the native plane/],
    [[{ leased: '0', sessions: 0 }], /Native writers are active.*stop the native plane/]
  ]) {
    const busy = new FakeClient(new Map(), { writers });
    await assert.rejects(() => runMigrations(busy, { directory: dir, logger: { info() {} } }), refusal);
    assert(!busy.calls.some(c => c.sql === 'BEGIN' || /CREATE TABLE first/.test(c.sql)), 'a refused run applies nothing');
    assert(busy.calls.some(c => /pg_advisory_unlock/.test(c.sql)), 'the lock is released after a refusal');
  }
  const idle = new FakeClient(new Map(), { writers: [{ leased: 0, sessions: 0 }] });
  assert.deepStrictEqual((await runMigrations(idle, { directory: dir, logger: { info() {} } })).applied, ['001_first', '002_second']);
  const overridden = new FakeClient(new Map(), { writers: [{ leased: 1, sessions: 1 }] });
  const told = [];
  const forced = await runMigrations(overridden, { directory: dir, logger: { info: line => told.push(line) }, allowActiveWriters: true });
  assert.deepStrictEqual(forced.applied, ['001_first', '002_second']);
  assert(!overridden.calls.some(gateQuery), 'the override asks nothing');
  assert.match(told[0], /^Active-writer check overridden/, 'and is said before anything is applied');
  const current = new FakeClient(new Map(migrations.map(m => [m.id, m.checksum])), { writers: [{ leased: 1, sessions: 1 }] });
  told.length = 0;
  assert.deepStrictEqual((await runMigrations(current, { directory: dir, logger: { info: line => told.push(line) }, allowActiveWriters: true })).applied, []);
  assert.deepStrictEqual(told, [], 'with nothing pending there was no check to override');
  assert.deepStrictEqual((await runMigrations(current, { directory: dir, logger: { info() {} } })).applied, []);
  assert(!current.calls.some(gateQuery), 'nothing pending asks nothing');

  /*
   * What is applied must be a prefix of this build's migrations before
   * anything is applied: a change, a migration this build does not have or a
   * gap refuses the run with nothing done, however late in the list it is.
   */
  const third = path.join(dir, '003_third.sql');
  fs.writeFileSync(third, 'CREATE TABLE third(id int);\n');
  const sums = Object.fromEntries(loadMigrations(dir).map(m => [m.id, m.checksum]));
  for (const [record, refusal] of [
    [[['002_second', '0'.repeat(64)]], /Migration checksum mismatch for 002_second; applied migrations are immutable/],
    [[['001_first', sums['001_first']], ['999_unknown', 'f'.repeat(64)]], /migrations this build does not have \(999_unknown\)/],
    [[['001_first', sums['001_first']], ['003_third', sums['003_third']]], /Migrations after 002_second are applied and it is not/]
  ]) {
    const foreign = new FakeClient(new Map(record), { writers: [{ leased: 0, sessions: 0 }] });
    await assert.rejects(() => runMigrations(foreign, { directory: dir, logger: { info() {} }, allowActiveWriters: true }), error => {
      assert(error instanceof MigrationMismatchError);
      assert.match(error.message, refusal);
      return true;
    });
    assert(!foreign.calls.some(c => c.sql === 'BEGIN'), 'a record that is not this build\'s is applied nothing');
    assert(foreign.calls.some(c => /pg_advisory_unlock/.test(c.sql)));
  }
  fs.rmSync(third);

  /*
   * Two standings refuse a run whatever the override says, each naming the
   * statement that ends it: a role that may write scans and may not read the
   * migration record (a plane built before the schema gate could connect),
   * and default privileges that would give another role every new table.
   */
  for (const [standing, refusal] of [
    [{ writers: [{ leased: 0, sessions: 0 }], unfenced: ['nv_writer', '"Odd role"'] }, /GRANT SELECT ON nv_schema_migrations TO nv_writer, "Odd role", then run this again$/],
    [{ defaults: [{ place: ' IN SCHEMA public', kind: 'TABLES', grantee: 'nv_runtime' }, { place: '', kind: 'SEQUENCES', grantee: 'PUBLIC' }] },
      /ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM nv_runtime; ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM PUBLIC\./]
  ]) {
    const open = new FakeClient(new Map(), standing);
    await assert.rejects(() => runMigrations(open, { directory: dir, logger: { info() {} }, allowActiveWriters: true }), refusal);
    assert(!open.calls.some(c => c.sql === 'BEGIN'), 'nothing is applied');
    const done = new FakeClient(new Map(migrations.map(m => [m.id, m.checksum])), standing);
    assert.deepStrictEqual((await runMigrations(done, { directory: dir, logger: { info() {} } })).applied, [], 'nothing pending, nothing refused');
  }

  /*
   * Where the migrations are is always said. A list from loadMigrations in
   * place of the options -- the slip ten tests once made -- is refused rather
   * than read as "apply everything", and neither call touches the database.
   */
  for (const options of [undefined, {}, { directory: '' }, loadMigrations(dir)]) {
    const untouched = new FakeClient();
    await assert.rejects(() => runMigrations(untouched, options), /naming their directory/);
    await assert.rejects(() => verifyMigrations(untouched, options), /naming their directory/);
    assert.deepStrictEqual(untouched.calls, [], 'a refused call sends nothing');
  }
  console.log('migration tests passed');
})().finally(() => fs.rmSync(dir, { recursive: true, force: true })).catch(error => {
  console.error(error.stack || error);
  process.exitCode = 1;
});
