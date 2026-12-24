import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Queryable } from './queryable.ts';

const MIGRATION_FILE_RX = /^\d{3}_[a-z0-9_-]+\.sql$/i;
export const ADVISORY_LOCK_ID = 562935221; // stable project-specific PostgreSQL advisory lock id

export interface Migration {
  readonly id: string;
  readonly file: string;
  readonly sql: string;
  readonly checksum: string;
}

/*
 * Where the migrations are is the caller's to say: the server and the operator
 * tools name their own release's db/migrations, and a test names a fixture. A
 * call without one is refused rather than resolved against wherever this
 * module happens to sit -- and that refusal is what catches the easy slip of
 * passing loadMigrations()'s list where these options belong, which used to
 * be read as "no options" and apply every migration in the default directory.
 */
export interface MigrationOptions {
  readonly directory: string;
  readonly logger?: { readonly info?: (message: string) => void } | null;
  /* Apply even while the native plane is at work (NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS). */
  readonly allowActiveWriters?: boolean;
}

export interface MigrationVerification {
  readonly ok: boolean;
  readonly expectedLatest: string;
  readonly missing: string[];
  readonly changed: string[];
  readonly unknown: unknown[];
}

export function checksum(sql: unknown): string {
  return createHash('sha256').update(String(sql).replace(/\r\n/g, '\n')).digest('hex');
}

export function loadMigrations(directory: string): Migration[] {
  const files = readdirSync(directory)
    .filter(file => MIGRATION_FILE_RX.test(file))
    .sort((a, b) => a.localeCompare(b));
  const ids = new Set<string>();
  return files.map(file => {
    const id = file.replace(/\.sql$/i, '');
    if (ids.has(id)) throw new Error(`Duplicate migration id: ${id}`);
    ids.add(id);
    const sql = readFileSync(join(directory, file), 'utf8').replace(/\r\n/g, '\n');
    if (!sql.trim()) throw new Error(`Migration ${id} is empty`);
    return { id, file, sql, checksum: checksum(sql) };
  });
}

/*
 * A database is of one of two lineages for good, and its record says which
 * (ADR-126): one that 001 began has every numbered file, and one made new
 * since has `baseline/`'s single file, which is what the files up to its own
 * number make together, and then the numbered ones after it. A release
 * without that directory knows the first lineage alone.
 */
const BASELINE_DIRECTORY = 'baseline';
const numberOf = (id: string): string => id.split('_', 1).join();

export function loadBaseline(directory: string): Migration[] {
  const place = join(directory, BASELINE_DIRECTORY);
  if (!existsSync(place)) return [];
  const [baseline, ...others] = loadMigrations(place);
  if (!baseline || others.length) throw new Error(`${place} must hold one baseline`);
  const after = loadMigrations(directory).filter(({ id }) => numberOf(id) > numberOf(baseline.id));
  return [baseline, ...after];
}

/* What this build has for a database of this record. One with nothing applied yet is made by the baseline, where there is one. */
function lineageOf(directory: string, applied: ReadonlyMap<unknown, unknown>): Migration[] {
  const made = loadBaseline(directory);
  const [baseline] = made;
  return baseline && (!applied.size || applied.has(baseline.id)) ? made : loadMigrations(directory);
}

/* Keyed by the id exactly as the database returned it. */
function appliedChecksums(rows: readonly Record<string, unknown>[] | undefined): Map<unknown, unknown> {
  return new Map((rows || []).map(row => [row.migration_id, row.checksum]));
}

/* How the database's record differs from the migrations this build carries. */
function differences(migrations: readonly Migration[], applied: ReadonlyMap<unknown, unknown>) {
  const expected = new Set<unknown>(migrations.map(item => item.id));
  return {
    missing: migrations.filter(item => !applied.has(item.id)).map(item => item.id),
    changed: migrations.filter(item => applied.has(item.id) && applied.get(item.id) !== item.checksum).map(item => item.id),
    unknown: [...applied.keys()].filter(id => !expected.has(id))
  };
}

/* The database's record is not one this build may go on from. Nothing was applied to it. */
export class MigrationMismatchError extends Error {
  override readonly name = 'MigrationMismatchError';
}

/*
 * What is applied is a prefix of this build's migrations, each as this build
 * has it, or nothing is applied to it at all: a run that finds the difference
 * half way has already changed a database that is another build's.
 */
function refuseMismatch({ missing, changed, unknown }: ReturnType<typeof differences>, applied: ReadonlyMap<unknown, unknown>): void {
  if (changed.length) {
    throw new MigrationMismatchError(`Migration checksum mismatch for ${changed.join(', ')}; applied migrations are immutable`);
  }
  if (unknown.length) {
    throw new MigrationMismatchError(`The database holds migrations this build does not have (${unknown.join(', ')}): another build migrated it, and this one applies nothing to it`);
  }
  const passed = missing.filter(id => [...applied.keys()].some(later => String(later) > id));
  if (passed.length) {
    throw new MigrationMismatchError(`Migrations after ${passed.join(', ')} are applied and ${passed.length === 1 ? 'it is' : 'they are'} not: the record has a gap, and nothing is applied out of order`);
  }
}

/*
 * What a database holds beside its record of migrations, up to five names of
 * it: nothing, and it is new. It is asked of the schema this session makes
 * things in, for anything at all, and of every other on its search path for
 * things of ours: a session finds a name in whichever has it first, so what is
 * there would be used beside what is made here. What an extension brought is
 * not ours or anybody's.
 */
export async function heldBesideRecord(client: Queryable): Promise<string[]> {
  const result = await client.query(`SELECT held.kind, CASE WHEN held.here THEN held.name ELSE held.place || '.' || held.name END AS name FROM (
      SELECT every.*, n.nspname::text AS place, n.nspname = current_schema() AS here FROM (
        SELECT 'relation' AS kind, c.relname::text AS name, c.relnamespace AS schema, c.oid, 'pg_class'::regclass AS catalog
          FROM pg_class c WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
        UNION ALL SELECT 'function', p.proname::text, p.pronamespace, p.oid, 'pg_proc'::regclass FROM pg_proc p
        UNION ALL SELECT 'type', t.typname::text, t.typnamespace, t.oid, 'pg_type'::regclass FROM pg_type t LEFT JOIN pg_class row_of ON row_of.oid = t.typrelid
         WHERE t.typtype IN ('d', 'e', 'r') OR row_of.relkind = 'c'
      ) every JOIN pg_namespace n ON n.oid = every.schema AND n.nspname = ANY(current_schemas(false))
    ) held
   WHERE CASE WHEN held.here THEN held.name <> 'nv_schema_migrations' ELSE held.name LIKE 'nv\\_%' END
     AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = held.catalog AND d.objid = held.oid AND d.deptype = 'e')
   ORDER BY 1, 2 LIMIT 5`);
  return (result.rows || []).map(row => `${String(row.kind)} ${String(row.name)}`);
}

/*
 * The record is read wherever the search path finds it, and a table is made in
 * the path's first schema. Where that is another, one made there would hide the
 * database's own record from everything that reads it, and look new. So this is
 * asked before the record is made.
 */
async function refuseRecordElsewhere(client: Queryable): Promise<void> {
  const result = await client.query(`SELECT n.nspname::text AS elsewhere, current_schema()::text AS here
     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.oid = to_regclass('nv_schema_migrations') AND n.nspname <> current_schema()`);
  const [found] = result.rows || [];
  if (found?.elsewhere === undefined) return;
  throw new MigrationMismatchError(`The record of migrations is in the schema ${String(found.elsewhere)}, and this session makes its tables in ${String(found.here)}: set the role's search_path to ${String(found.elsewhere)}. Nothing was applied`);
}

/*
 * The baseline makes a new database, and only that. One that holds things and
 * has no record of how they came is not new: it may be another program's, or
 * one whose record was lost, and what the baseline made there would stand
 * beside or fail over what is there.
 */
async function refuseInhabited(client: Queryable): Promise<void> {
  const held = await heldBesideRecord(client);
  if (!held.length) return;
  throw new MigrationMismatchError(`The database has no record of migrations and is not empty (${held.join(', ')}): a new one is made in an empty database, and nothing was applied to this one`);
}

/*
 * A plane built before the schema gate never takes the runner's lock, and a
 * count of its sessions says only what is connected now: one that connects a
 * moment later writes against the schema this run is changing. It does check
 * its role on every new connection, and refuses one that may read a table it
 * does not name. It does not name the migration record, which a plane with
 * the gate must read. So the grant of that read is the fence: given before
 * the run, no plane built before the gate can connect again, and the count
 * after it is enough for those already connected. While a role that may
 * write scans lacks it, nothing is applied, whatever the override says.
 */
async function refuseUnfencedWriters(client: Queryable): Promise<void> {
  const result = await client.query(`SELECT quote_ident(rolname) AS writer FROM pg_roles
     WHERE rolcanlogin AND has_any_column_privilege(oid, 'nv_code_scans', 'UPDATE')
       AND NOT has_table_privilege(oid, 'nv_schema_migrations', 'SELECT')
     ORDER BY rolname`);
  const writers = (result.rows || []).map(row => String(row.writer));
  if (!writers.length) return;
  throw new Error(`${writers.join(', ')} may write scans and may not read the migration record, so a plane built before the schema gate could still connect while this runs: `
    + `GRANT SELECT ON nv_schema_migrations TO ${writers.join(', ')}, then run this again`);
}

/*
 * A table is made with the default privileges of the role that makes it, so
 * a default that gives another role writes gives it every table a migration
 * defines, from the moment it is there and before its named grants and its
 * row security are looked at. It is taken back first; nothing here is.
 */
async function refuseWritingDefaults(client: Queryable): Promise<void> {
  const result = await client.query(`SELECT DISTINCT
      CASE WHEN d.defaclnamespace = 0 THEN '' ELSE ' IN SCHEMA ' || d.defaclnamespace::regnamespace END AS place,
      CASE d.defaclobjtype WHEN 'S' THEN 'SEQUENCES' ELSE 'TABLES' END AS kind,
      CASE WHEN given.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(given.grantee)) END AS grantee
     FROM pg_default_acl d
     JOIN pg_roles maker ON maker.oid = d.defaclrole AND maker.rolname = current_user
     CROSS JOIN LATERAL aclexplode(d.defaclacl) given
    WHERE d.defaclobjtype IN ('r', 'S') AND given.grantee <> d.defaclrole AND given.privilege_type <> 'SELECT'
      AND (d.defaclnamespace = 0 OR d.defaclnamespace = to_regnamespace(quote_ident(current_schema())))
    ORDER BY 1, 2, 3`);
  if (!result.rows?.length) return;
  const remedies = result.rows.map(row => `ALTER DEFAULT PRIVILEGES${String(row.place)} REVOKE ALL ON ${String(row.kind)} FROM ${String(row.grantee)}`);
  throw new Error(`The migrating role's default privileges let another role write every table a migration makes. As that role, run: ${remedies.join('; ')}. Then run this again, and grant by table`);
}

/*
 * A migration changes what the native plane reads and writes, and a plane
 * built before it may write rows it refuses: under 043, a plane built before
 * it fails every scan end it records, and its claim sweeps fail with them, so
 * the queue stalls. A plane built with the schema gate writes nothing while
 * this runs or once the schema moved; one built before it is kept from
 * connecting by the fence above. So pending migrations are not applied while
 * the plane is at work -- a scan holding a live lease, or a session of the
 * plane -- unless the operator says so. Counts that cannot be read refuse,
 * as counts above zero do.
 */
async function refuseActiveWriters(client: Queryable): Promise<void> {
  const result = await client.query(`SELECT
      (SELECT count(*) FROM nv_code_scans WHERE state = 'running' AND lease_expires_at > now())::int AS leased,
      (SELECT count(*) FROM pg_stat_activity
        WHERE datname = current_database() AND application_name = 'nv-native-authority'
          AND pid <> pg_backend_pid())::int AS sessions`);
  const { leased, sessions } = result.rows?.[0] || {};
  if (leased === 0 && sessions === 0) return;
  /* The plane's leases stand a minute (LEASE_SECONDS, scans.rs), and with no session of the plane nothing renews one. */
  const remedy = sessions === 0 && Number.isInteger(leased)
    ? 'no plane is connected, so the leases end within a minute: run this again then'
    : 'stop the native plane before migrating, or set NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS=1';
  throw new Error(`Native writers are active (${String(leased)} leased scans, ${String(sessions)} plane sessions): ${remedy}`);
}

function migrationsDirectory(options: unknown): string {
  const directory = options && typeof options === 'object' && !Array.isArray(options)
    ? (options as { readonly directory?: unknown }).directory
    : undefined;
  if (typeof directory !== 'string' || !directory) {
    throw new TypeError('Migrations need options naming their directory: { directory }');
  }
  return directory;
}

export async function runMigrations(client: Queryable, options: MigrationOptions): Promise<{ applied: string[]; total: number }> {
  const directory = migrationsDirectory(options);
  const logger = options.logger || console;
  const applied: string[] = [];
  await client.query('SELECT pg_advisory_lock($1)', [ADVISORY_LOCK_ID]);
  try {
    await refuseRecordElsewhere(client);
    await client.query(`CREATE TABLE IF NOT EXISTS nv_schema_migrations (
      migration_id text PRIMARY KEY,
      checksum text NOT NULL,
      applied_at timestamptz NOT NULL DEFAULT now()
    )`);
    const existingResult = await client.query('SELECT migration_id, checksum FROM nv_schema_migrations ORDER BY migration_id');
    const existing = appliedChecksums(existingResult.rows);
    const migrations = lineageOf(directory, existing);
    const found = differences(migrations, existing);
    refuseMismatch(found, existing);
    if (!existing.size && loadBaseline(directory).length) await refuseInhabited(client);
    if (found.missing.length) {
      await refuseWritingDefaults(client);
      const scans = await client.query(`SELECT to_regclass('nv_code_scans') IS NOT NULL AS present`);
      const native = scans.rows?.[0]?.present !== false;
      if (native) await refuseUnfencedWriters(client);
      if (options.allowActiveWriters !== true) { if (native) await refuseActiveWriters(client); }
      else if (logger && typeof logger.info === 'function') {
        logger.info('Active-writer check overridden (NV_DATABASE_MIGRATION_ALLOW_ACTIVE_WRITERS=1): migrating without asking whether the native plane is at work');
      }
    }

    for (const migration of migrations.filter(item => !existing.has(item.id))) {
      await client.query('BEGIN');
      try {
        await client.query(migration.sql);
        await client.query(
          'INSERT INTO nv_schema_migrations(migration_id, checksum) VALUES($1,$2)',
          [migration.id, migration.checksum]
        );
        await client.query('COMMIT');
        applied.push(migration.id);
        if (logger && typeof logger.info === 'function') logger.info(`Applied database migration ${migration.id}`);
      } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        throw error;
      }
    }
    return { applied, total: migrations.length };
  } finally {
    await client.query('SELECT pg_advisory_unlock($1)', [ADVISORY_LOCK_ID]).catch(() => {});
  }
}

/*
 * Verifying reads, and creates nothing. It used to open by creating the
 * migration record if it was absent, and CREATE TABLE IF NOT EXISTS needs the
 * right to create in the schema even when the table is there: so the server's
 * own credential had to be one that can define tables, and a server given a
 * role that owns nothing never became ready. A store with no migration record
 * has had no migration applied, and that is what is reported for it.
 */
export async function verifyMigrations(client: Queryable, options: MigrationOptions): Promise<MigrationVerification> {
  const directory = migrationsDirectory(options);
  const record = await client.query(`SELECT to_regclass('nv_schema_migrations') IS NOT NULL AS present`);
  const result = record.rows?.[0]?.present === true
    ? await client.query('SELECT migration_id, checksum FROM nv_schema_migrations ORDER BY migration_id')
    : { rows: [] };
  const applied = appliedChecksums(result.rows);
  const migrations = lineageOf(directory, applied);
  const { missing, changed, unknown } = differences(migrations, applied);
  return Object.freeze({
    ok: missing.length === 0 && changed.length === 0 && unknown.length === 0,
    expectedLatest: migrations.at(-1)?.id || '',
    missing,
    changed,
    unknown
  });
}
