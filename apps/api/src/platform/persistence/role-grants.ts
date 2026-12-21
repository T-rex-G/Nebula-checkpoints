/*
 * What the role the server runs as may do, in the database itself (ADR-101).
 *
 * A deployment keeps two roles. The owner defines the schema, applies
 * migrations and makes an operator's decisions. The runtime role is the
 * service's: it reads and changes rows and owns nothing. That is said twice
 * over, because neither way of saying it is enough alone.
 *
 * Privileges say what a table may have done to it at all: nothing defined,
 * altered, dropped or emptied; the record of migrations read and never
 * written; the evidence chain and the identity record appended to and never
 * rewritten. This module writes those statements out and reads back what a
 * credential actually holds.
 *
 * Rules in the schema (migration 035) say what privileges cannot: which
 * change of a directory row is a sign-in's and which is a decision. They
 * hold whatever was granted.
 *
 * Granting is the operator's act, with the owner's credential
 * (scripts/db-role-grants.js writes the statements out and checks a
 * credential); the server changes no privilege.
 */
import type { Queryable } from './queryable.ts';
import { roleSettingStatements } from './role-settings.ts';
import { isFields } from '../values/fields.ts';

/* A role, database or schema name as PostgreSQL would accept it quoted, and nothing that could end the quoting. */
const NAME = /^[A-Za-z_][A-Za-z0-9_$-]{0,62}$/;

/* What the runtime role holds on a table of the schema unless the table is named below. */
export const RUNTIME_TABLE_PRIVILEGES: readonly string[] = Object.freeze(['SELECT', 'INSERT', 'UPDATE', 'DELETE']);

/* What no table gives it. */
export const RUNTIME_REFUSED_PRIVILEGES: readonly string[] = Object.freeze(['TRUNCATE', 'REFERENCES', 'TRIGGER']);

/*
 * The tables it holds less on, and what it keeps. A directory table keeps
 * UPDATE because a sign-in locks the rows it reads, which PostgreSQL allows
 * only to a role that may update them; what an update may then change is the
 * schema's rule, not a privilege.
 */
export const RUNTIME_RESTRICTED_TABLES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  nv_schema_migrations: Object.freeze(['SELECT']),
  nv_evidence_chain: Object.freeze(['SELECT', 'INSERT']),
  nv_identity_events: Object.freeze(['SELECT', 'INSERT']),
  nv_identity_principals: Object.freeze(['SELECT', 'INSERT', 'UPDATE']),
  nv_external_identities: Object.freeze(['SELECT', 'INSERT', 'UPDATE']),
  nv_identity_scopes: Object.freeze(['SELECT', 'INSERT', 'UPDATE']),
  nv_identity_scope_claims: Object.freeze(['SELECT', 'INSERT', 'UPDATE']),
  /* A workspace and its membership are made by a sign-in and changed or ended by nobody but the owner's role (036). */
  nv_account_workspaces: Object.freeze(['SELECT', 'INSERT']),
  nv_account_workspace_members: Object.freeze(['SELECT', 'INSERT']),
  /* The connected assets (038) have one writer, the native asset store under a role of its own (ADR-112): the runtime role holds nothing on them. */
  nv_asset_issuers: Object.freeze([]),
  nv_asset_connections: Object.freeze([]),
  nv_asset_proofs: Object.freeze([]),
  nv_asset_repositories: Object.freeze([]),
  nv_asset_grants: Object.freeze([]),
  nv_asset_connect_states: Object.freeze([]),
  nv_asset_webhook_deliveries: Object.freeze([]),
  nv_asset_audit: Object.freeze([]),
  /* The code security scans (039, ADR-113): the asset store's too. */
  nv_code_scans: Object.freeze([]),
  nv_code_scan_findings: Object.freeze([]),
  nv_code_scan_files: Object.freeze([]),
  /* What an owner decided about a finding (042): the asset store's too. */
  nv_code_finding_decisions: Object.freeze([]),
  /* Dependency intelligence (044, ADR-114): the asset store's too. */
  nv_code_scan_inventories: Object.freeze([]),
  nv_code_scan_components: Object.freeze([]),
  nv_asset_dependency_consents: Object.freeze([]),
  nv_dependency_lookup_cache: Object.freeze([]),
  nv_code_scan_lookups: Object.freeze([]),
  nv_code_scan_finding_advisories: Object.freeze([])
});

export interface RuntimeRoleNames {
  /* The role the service connects as. It exists already: its password is the operator's to set and is never written here. */
  readonly runtime: unknown;
  /* The role that owns the tables and applies migrations. */
  readonly owner: unknown;
  readonly database: unknown;
  readonly schema?: unknown;
}

function named(value: unknown, what: string): string {
  if (typeof value !== 'string' || !NAME.test(value)) throw new TypeError(`${what} is named by letters, digits, underscores, dollars and hyphens, at most 63`);
  return `"${value}"`;
}

/*
 * The statements that make a role the runtime role, in order. They are run by
 * the owner. Run again, they leave the same privileges: the role's are taken
 * away whole before they are given.
 */
export function runtimeGrantStatements(names: RuntimeRoleNames): readonly string[] {
  const runtime = named(names.runtime, 'A role');
  const owner = named(names.owner, 'A role');
  const database = named(names.database, 'A database');
  const schema = named(names.schema === undefined ? 'public' : names.schema, 'A schema');
  if (runtime === owner) throw new TypeError('The runtime role is not the owner');
  const rows = RUNTIME_TABLE_PRIVILEGES.join(', ');
  /*
   * The role's attributes are not set here. A role made by CREATE ROLE with a
   * login and a password has none of the five that matter, and a role that
   * is not a superuser may not even say NOSUPERUSER of another. What the
   * role has is read back and held to account by the check.
   */
  return Object.freeze([
    /* The owner keeps what the database gave everybody before everybody loses the right to create temporary tables in it. */
    `GRANT CONNECT, TEMPORARY ON DATABASE ${database} TO ${owner}`,
    `REVOKE TEMPORARY ON DATABASE ${database} FROM PUBLIC`,
    `REVOKE ALL ON DATABASE ${database} FROM ${runtime}`,
    `GRANT CONNECT ON DATABASE ${database} TO ${runtime}`,
    `REVOKE ALL ON SCHEMA ${schema} FROM ${runtime}`,
    `GRANT USAGE ON SCHEMA ${schema} TO ${runtime}`,
    `REVOKE ALL ON ALL TABLES IN SCHEMA ${schema} FROM ${runtime}`,
    `GRANT ${rows} ON ALL TABLES IN SCHEMA ${schema} TO ${runtime}`,
    ...Object.entries(RUNTIME_RESTRICTED_TABLES).map(([table, kept]) =>
      `REVOKE ${RUNTIME_TABLE_PRIVILEGES.filter(privilege => !kept.includes(privilege)).join(', ')} ON ${schema}."${table}" FROM ${runtime}`),
    /* The removal of a retired scope's rows is the owner's to call. The function refuses anybody else whoever may call it; a restore gives the call back to everybody, and this takes it away again. */
    `REVOKE ALL ON FUNCTION ${schema}.nv_identity_scope_purge(text) FROM PUBLIC, ${runtime}`,
    `REVOKE ALL ON ALL SEQUENCES IN SCHEMA ${schema} FROM ${runtime}`,
    `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ${schema} TO ${runtime}`,
    /* A table a later migration adds is the service's to read and change, as these are. One it must hold less on is restricted by that migration. */
    `ALTER DEFAULT PRIVILEGES FOR ROLE ${owner} IN SCHEMA ${schema} GRANT ${rows} ON TABLES TO ${runtime}`,
    `ALTER DEFAULT PRIVILEGES FOR ROLE ${owner} IN SCHEMA ${schema} GRANT USAGE, SELECT ON SEQUENCES TO ${runtime}`,
    ...roleSettingStatements(String(names.runtime))
  ]);
}

/* What a credential holds, as the catalogs report it for the role a session is. */
export interface RuntimeStanding {
  readonly role: string;
  readonly attributes: readonly string[];
  readonly memberOf: readonly string[];
  readonly databaseCreate: boolean;
  readonly databaseTemporary: boolean;
  readonly schemaCreate: boolean;
  readonly relationsOwned: number;
  readonly functionsOwned: number;
  readonly ownsDirectory: boolean;
  readonly mayRemoveRetiredRows: boolean;
  readonly functionsReadingTheSessionPath: number;
  readonly tables: Readonly<Record<string, readonly string[]>>;
}

const STANDING = `
  SELECT r.rolname AS role,
         array_remove(ARRAY[CASE WHEN r.rolsuper THEN 'SUPERUSER' END, CASE WHEN r.rolcreatedb THEN 'CREATEDB' END,
                            CASE WHEN r.rolcreaterole THEN 'CREATEROLE' END, CASE WHEN r.rolreplication THEN 'REPLICATION' END,
                            CASE WHEN r.rolbypassrls THEN 'BYPASSRLS' END], NULL) AS attributes,
         ARRAY(SELECT m.roleid::regrole::text FROM pg_auth_members m WHERE m.member = r.oid ORDER BY 1) AS member_of,
         has_database_privilege(current_user, current_database(), 'CREATE') AS database_create,
         has_database_privilege(current_user, current_database(), 'TEMPORARY') AS database_temporary,
         has_schema_privilege(current_user, current_schema(), 'CREATE') AS schema_create,
         (SELECT count(*)::int FROM pg_class c WHERE c.relnamespace = current_schema()::regnamespace AND c.relowner = r.oid) AS relations_owned,
         (SELECT count(*)::int FROM pg_proc p WHERE p.pronamespace = current_schema()::regnamespace AND p.proowner = r.oid) AS functions_owned,
         nv_role_owns_directory() AS owns_directory,
         has_function_privilege(current_user, 'nv_identity_scope_purge(text)', 'EXECUTE') AS may_remove,
         (SELECT count(*)::int FROM pg_proc p
           WHERE p.pronamespace = current_schema()::regnamespace AND p.proname LIKE 'nv\\_%' AND p.prokind = 'f'
             AND NOT EXISTS (SELECT 1 FROM unnest(coalesce(p.proconfig, '{}')) AS setting WHERE setting LIKE 'search_path=%')) AS unpinned,
         (SELECT coalesce(jsonb_object_agg(c.relname, ARRAY(
                   SELECT privilege FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) AS privilege
                    WHERE has_table_privilege(current_user, c.oid, privilege))), '{}'::jsonb)
            FROM pg_class c
           WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p') AND c.relname LIKE 'nv\\_%') AS tables
    FROM pg_roles r WHERE r.rolname = current_user`;

const strings = (value: unknown): readonly string[] => Object.freeze(Array.isArray(value) ? value.map(String) : []);

export async function readRuntimeStanding(db: Queryable): Promise<RuntimeStanding> {
  const row = (await db.query(STANDING)).rows?.[0];
  if (!row) throw new Error('The session\'s role could not be read');
  const read = isFields(row.tables) && !Array.isArray(row.tables) ? row.tables : {};
  /* In name order, so two readings of one role compare equal whatever order the database answered in. */
  const tables: Record<string, readonly string[]> = {};
  for (const table of Object.keys(read).sort()) tables[table] = strings(read[table]);
  return Object.freeze({
    role: String(row.role),
    attributes: strings(row.attributes),
    memberOf: strings(row.member_of),
    databaseCreate: row.database_create === true,
    databaseTemporary: row.database_temporary === true,
    schemaCreate: row.schema_create === true,
    relationsOwned: Number(row.relations_owned),
    functionsOwned: Number(row.functions_owned),
    ownsDirectory: row.owns_directory === true,
    mayRemoveRetiredRows: row.may_remove === true,
    functionsReadingTheSessionPath: Number(row.unpinned),
    tables: Object.freeze(tables)
  });
}

/* What a table gives the runtime role. */
export function runtimePrivilegesOf(table: string): readonly string[] {
  return RUNTIME_RESTRICTED_TABLES[table] || RUNTIME_TABLE_PRIVILEGES;
}

/*
 * Where a credential is not the runtime role's: `excess` is what it may do
 * and must not, `missing` what the service needs and it lacks. Both empty is
 * the runtime role.
 */
export function runtimeDifferences(standing: RuntimeStanding): { readonly excess: readonly string[]; readonly missing: readonly string[] } {
  const excess: string[] = [];
  const missing: string[] = [];
  for (const attribute of standing.attributes) excess.push(`the role is ${attribute}`);
  for (const role of standing.memberOf) excess.push(`the role is a member of ${role}`);
  if (standing.databaseCreate) excess.push('it may create a schema in the database');
  if (standing.databaseTemporary) excess.push('it may create temporary tables');
  if (standing.schemaCreate) excess.push('it may define a table or a function in the schema');
  if (standing.relationsOwned > 0) excess.push(`it owns ${standing.relationsOwned} relations of the schema`);
  if (standing.functionsOwned > 0) excess.push(`it owns ${standing.functionsOwned} functions of the schema`);
  if (standing.ownsDirectory) excess.push('the schema takes it for the owner, so it may make an operator\'s decisions');
  if (standing.mayRemoveRetiredRows) excess.push('it may run the removal of a retired scope\'s rows');
  if (standing.functionsReadingTheSessionPath > 0) excess.push(`${standing.functionsReadingTheSessionPath} functions of the schema read the session's search path`);
  for (const [table, held] of Object.entries(standing.tables)) {
    const allowed = runtimePrivilegesOf(table);
    for (const privilege of held) if (!allowed.includes(privilege)) excess.push(`${privilege} on ${table}`);
    for (const privilege of allowed) if (!held.includes(privilege)) missing.push(`${privilege} on ${table}`);
  }
  for (const table of Object.keys(RUNTIME_RESTRICTED_TABLES)) {
    if (!Object.hasOwn(standing.tables, table)) missing.push(`the table ${table}`);
  }
  return Object.freeze({ excess: Object.freeze(excess), missing: Object.freeze(missing) });
}
