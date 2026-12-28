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
 * The runtime role holds what RUNTIME_TABLES names and nothing else. A table
 * the list does not name gives it nothing: the native asset store's tables,
 * and any table a later migration adds until the list names it and the
 * statements are run again. A table the service needs and was not given
 * fails where it is used. What the check reads (readRuntimeStanding) is the
 * role's attributes, memberships and ownership, the owners' defaults to it
 * and to everybody, whether it may switch triggers off, and what it may do on
 * the schema's nv_ relations, on a whole table or on a column of it; anything
 * there beyond the list keeps a production server in verify mode from being
 * ready (database-lifecycle.ts). Sequences, and relations of other schemas or
 * not named nv_, are not read.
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

/* What the runtime role holds on a table the service reads and changes freely. */
export const RUNTIME_TABLE_PRIVILEGES: readonly string[] = Object.freeze(['SELECT', 'INSERT', 'UPDATE', 'DELETE']);

/* What no table gives it. MAINTAIN is PostgreSQL 17's: a lock, a rewrite and a refresh, none of them the service's. */
export const RUNTIME_REFUSED_PRIVILEGES: readonly string[] = Object.freeze(['TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']);

/*
 * The tables the runtime role reads and changes freely. Most are the earlier
 * product's and nothing in apps/api/src names them any more. The role keeps
 * them until the migration that drops them, in one release with that
 * migration and never before it: an account's first sign-in counts the rows
 * kept under its key in 26 of them, as the role that signs it in
 * (nv_identity_scope_rows, 034), and is refused where it may not read one.
 */
const SERVICE_TABLES = [
  'nv_account_sessions',
  'nv_alpha_audit_purge_authorizations', 'nv_alpha_cleanup_manifest', 'nv_alpha_cleanup_tasks', 'nv_alpha_cohort_retention', 'nv_alpha_deletion_blocks',
  'nv_alpha_deletion_requests', 'nv_alpha_feedback', 'nv_alpha_invites', 'nv_alpha_provider_bindings', 'nv_alpha_provider_session_ownership',
  'nv_alpha_provider_webhook_ownership', 'nv_alpha_purge_reports', 'nv_alpha_redemption_locks', 'nv_alpha_retained_integrity', 'nv_alpha_sessions', 'nv_alpha_testers',
  'nv_code_audit_alerts', 'nv_code_audit_components', 'nv_code_audit_findings', 'nv_code_audit_resolutions', 'nv_code_audit_triage', 'nv_code_audit_triage_events', 'nv_code_audits',
  'nv_exposure_findings', 'nv_exposure_history_sightings', 'nv_exposure_observations', 'nv_exposure_readability_probes', 'nv_exposure_scans', 'nv_exposure_verifications',
  'nv_github_app_audit', 'nv_github_app_installations',
  'nv_governance_activation_evidence', 'nv_governance_activations', 'nv_governance_approvals', 'nv_governance_audit', 'nv_governance_event_outbox',
  'nv_governance_exception_events', 'nv_governance_exception_requests', 'nv_governance_exports', 'nv_governance_idempotency', 'nv_governance_notification_preferences',
  'nv_governance_policies', 'nv_governance_policy_decisions', 'nv_governance_policy_drafts', 'nv_governance_policy_heads', 'nv_governance_policy_versions',
  'nv_governance_review_assignments', 'nv_governance_version_withdrawals', 'nv_governance_webhook_attempts', 'nv_governance_webhook_deliveries', 'nv_governance_webhooks',
  'nv_intelligence_events', 'nv_rate_limit_buckets', 'nv_recovery_snapshots', 'nv_security_state', 'nv_sessions', 'nv_single_use_guards', 'nv_webhooks'
];

/*
 * Every relation the runtime role holds anything on, and what it holds there.
 * test/role-grants.test.js holds the list to the migrations and to the
 * server's own SQL. A directory table keeps UPDATE because a sign-in locks
 * the rows it reads, which PostgreSQL allows only to a role that may update
 * them; what an update may then change is the schema's rule, not a privilege.
 *
 * The connected assets (038), the code security scans (039, ADR-113), the
 * decisions about a finding (042), dependency intelligence (044, ADR-114) and
 * a workspace's sites (048, 055) are not here: they have one writer, the native
 * asset store under a role of its own (ADR-112), and the runtime role holds
 * nothing on them.
 */
export const RUNTIME_TABLES: Readonly<Record<string, readonly string[]>> = Object.freeze({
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
  /* A view (034): nv_identity_same_actor reads it as its caller, when a rule keeps a person from deciding their own request. */
  nv_identity_actor_keys: Object.freeze(['SELECT']),
  ...Object.fromEntries(SERVICE_TABLES.map(table => [table, RUNTIME_TABLE_PRIVILEGES]))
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
 * the owner, in one transaction (psql --single-transaction), so no session
 * of the service meets a table between its revoke and its grant. Run again,
 * they leave the same privileges: the role's are taken away whole before
 * they are given. They are run again after every migration that adds a table
 * the service needs.
 */
export function runtimeGrantStatements(names: RuntimeRoleNames): readonly string[] {
  const runtime = named(names.runtime, 'A role');
  const owner = named(names.owner, 'A role');
  const database = named(names.database, 'A database');
  const schema = named(names.schema === undefined ? 'public' : names.schema, 'A schema');
  if (runtime === owner) throw new TypeError('The runtime role is not the owner');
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
    ...Object.entries(RUNTIME_TABLES).map(([table, held]) => `GRANT ${held.join(', ')} ON ${schema}."${table}" TO ${runtime}`),
    /* The removal of a retired scope's rows is the owner's to call. The function refuses anybody else whoever may call it; a restore gives the call back to everybody, and this takes it away again. */
    `REVOKE ALL ON FUNCTION ${schema}.nv_identity_scope_purge(text) FROM PUBLIC, ${runtime}`,
    `REVOKE ALL ON ALL SEQUENCES IN SCHEMA ${schema} FROM ${runtime}`,
    `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ${schema} TO ${runtime}`,
    /* A table or a sequence the owner makes later gives the runtime role nothing. This also takes back the default the statements of earlier releases gave. */
    `ALTER DEFAULT PRIVILEGES FOR ROLE ${owner} IN SCHEMA ${schema} REVOKE ALL ON TABLES FROM ${runtime}`,
    `ALTER DEFAULT PRIVILEGES FOR ROLE ${owner} IN SCHEMA ${schema} REVOKE ALL ON SEQUENCES FROM ${runtime}`,
    ...roleSettingStatements(String(names.runtime))
  ]);
}

/*
 * What the native plane's two roles hold at this release's schema, and nothing
 * else: the reader's of a session's standing, and the writer's, the asset
 * store's (ADR-112). The plane holds each of its connections to the same two
 * lists (READER and ASSET_WRITER, native/crates/nv-authority-pg), refuses a
 * role that holds more or less, and test/role-grants.test.js holds these to
 * those. An earlier release's plane has an earlier list: a database restored
 * for it takes that release's grants, not these.
 */
const READ: readonly string[] = Object.freeze(['SELECT']);
const APPEND: readonly string[] = Object.freeze(['SELECT', 'INSERT']);
const CHANGE: readonly string[] = Object.freeze(['SELECT', 'INSERT', 'UPDATE']);
const every = (held: readonly string[], ...tables: readonly string[]): Record<string, readonly string[]> => Object.fromEntries(tables.map(table => [table, held]));
export const NATIVE_READER_TABLES: Readonly<Record<string, readonly string[]>> = Object.freeze(
  every(READ, 'nv_account_sessions', 'nv_identity_principals', 'nv_account_workspaces', 'nv_account_workspace_members', 'nv_schema_migrations'));
export const NATIVE_WRITER_TABLES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  ...every(READ, 'nv_identity_principals', 'nv_account_workspaces', 'nv_account_workspace_members', 'nv_schema_migrations', 'nv_asset_site_suspensions'),
  ...every(CHANGE, 'nv_asset_issuers', 'nv_asset_connections', 'nv_asset_repositories', 'nv_asset_grants', 'nv_asset_watches', 'nv_code_scans', 'nv_code_scan_lookups',
    'nv_asset_site_policies', 'nv_advisory_feed', 'nv_advisory_snapshots', 'nv_asset_advisory_judgements', 'nv_asset_advisories', 'nv_workspace_advisories',
    'nv_assurance_standings', 'nv_assurance_reviews', 'nv_assurance_rules', 'nv_assurance_signature_standings', 'nv_provenance_trust'),
  ...every(APPEND, 'nv_asset_proofs', 'nv_asset_webhook_deliveries', 'nv_asset_audit', 'nv_code_scan_findings', 'nv_code_finding_decisions', 'nv_code_scan_inventories',
    'nv_code_scan_components', 'nv_asset_dependency_consents', 'nv_code_scan_finding_advisories', 'nv_assurance_records', 'nv_assurance_components', 'nv_assurance_claims',
    'nv_assurance_needs', 'nv_assurance_changes', 'nv_assurance_revocations', 'nv_advisory_list_names', 'nv_workspace_advisory_texts', 'nv_assurance_doubts',
    'nv_assurance_signatures'),
  ...every(Object.freeze(['SELECT', 'INSERT', 'DELETE']), 'nv_code_scan_manifests', 'nv_advisory_packages', 'nv_advisory_coverage', 'nv_advisory_feed_history',
    'nv_provenance_signers'),
  ...every(RUNTIME_TABLE_PRIVILEGES, 'nv_asset_connect_states', 'nv_asset_events', 'nv_code_scan_files', 'nv_dependency_lookup_cache', 'nv_asset_sites',
    'nv_asset_site_challenges', 'nv_asset_site_observations', 'nv_advisories', 'nv_advisory_lists')
});

/*
 * The statements that give the native plane's two roles what they hold, and
 * take back whatever else they held on this schema's tables: run by the owner
 * in one transaction, with the plane stopped, after every migration that adds
 * a table it needs, and on a restored database, which gives nobody anything.
 */
export function nativeGrantStatements(names: { readonly reader: unknown; readonly writer: unknown; readonly schema?: unknown }): readonly string[] {
  const reader = named(names.reader, 'A role');
  const writer = named(names.writer, 'A role');
  const schema = named(names.schema === undefined ? 'public' : names.schema, 'A schema');
  if (reader === writer) throw new TypeError('The reader is not the writer');
  return Object.freeze(([[reader, NATIVE_READER_TABLES], [writer, NATIVE_WRITER_TABLES]] as const).flatMap(([role, tables]) => [
    `REVOKE ALL ON ALL TABLES IN SCHEMA ${schema} FROM ${role}`,
    `REVOKE ALL ON ALL SEQUENCES IN SCHEMA ${schema} FROM ${role}`,
    ...Object.entries(tables).map(([table, held]) => `GRANT ${held.join(', ')} ON ${schema}."${table}" TO ${role}`)
  ]));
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
  /* Privileges the owners' defaults give it, or everybody, on what is made later, in any schema: to everybody, only on tables, sequences and schemas, where PostgreSQL gives none of its own. */
  readonly defaultPrivileges: number;
  /* Whether it may set session_replication_role, which stops the schema's rules from firing for its session. */
  readonly mayDisableTriggers: boolean;
  /* Each relation of the schema named nv_ -- table, view or materialized view -- and what it may do there, on the whole of it or on a column. */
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
         (SELECT count(*)::int FROM pg_default_acl d, aclexplode(d.defaclacl) a
           WHERE a.grantee = r.oid OR (a.grantee = 0 AND d.defaclobjtype IN ('r', 'S', 'n'))) AS defaults,
         has_parameter_privilege(current_user, 'session_replication_role', 'SET') AS may_disable_triggers,
         (SELECT coalesce(jsonb_object_agg(c.relname, ARRAY(
                   SELECT privilege FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']
                                                || CASE WHEN current_setting('server_version_num')::int >= 170000 THEN ARRAY['MAINTAIN'] ELSE ARRAY[]::text[] END) AS privilege
                    WHERE has_table_privilege(current_user, c.oid, privilege)
                       OR (privilege IN ('SELECT','INSERT','UPDATE','REFERENCES') AND has_any_column_privilege(current_user, c.oid, privilege)))), '{}'::jsonb)
            FROM pg_class c
           WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm') AND c.relname LIKE 'nv\\_%') AS tables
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
    defaultPrivileges: Number(row.defaults),
    mayDisableTriggers: row.may_disable_triggers === true,
    tables: Object.freeze(tables)
  });
}

/* What a table gives the runtime role: nothing, unless the list names it. */
export function runtimePrivilegesOf(table: string): readonly string[] {
  return (Object.hasOwn(RUNTIME_TABLES, table) && RUNTIME_TABLES[table]) || [];
}

/* Said of a role that may set session_replication_role, by the reading here and by the attempt scripts/db-role-grants.js makes. */
export const TRIGGERS_OFF = 'it may switch triggers off for its own session';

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
  if (standing.mayDisableTriggers) excess.push(TRIGGERS_OFF);
  if (standing.defaultPrivileges > 0) excess.push(`the owners' defaults give it ${standing.defaultPrivileges} privileges on what is made later`);
  for (const [table, held] of Object.entries(standing.tables)) {
    const allowed = runtimePrivilegesOf(table);
    for (const privilege of held) if (!allowed.includes(privilege)) excess.push(`${privilege} on ${table}`);
    for (const privilege of allowed) if (!held.includes(privilege)) missing.push(`${privilege} on ${table}`);
  }
  for (const table of Object.keys(RUNTIME_TABLES)) {
    if (!Object.hasOwn(standing.tables, table)) missing.push(`the table ${table}`);
  }
  return Object.freeze({ excess: Object.freeze(excess), missing: Object.freeze(missing) });
}
