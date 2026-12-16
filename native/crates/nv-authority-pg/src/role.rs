//! What a store's role may hold, and the check that it holds no more.
//!
//! Every store of this crate connects as a role of its own and serves only
//! once [`problems`] finds nothing wrong with it: at start, and again on every
//! connection the pool opens (`after_connect`), so a grant given or a role
//! changed after start refuses the next connection rather than going unseen
//! until a restart. What the check cannot see is a privilege granted while a
//! connection is already open: PostgreSQL applies it at once, and the pool
//! notices it only when that connection is replaced. The pool's lifetime bound
//! ([`CONNECTION_LIFETIME`]) is the longest such a grant can go unseen.
//!
//! Every connection pins its search path to the store's schema with
//! `pg_temp` last, from its startup options, which win over any
//! `ALTER ROLE … SET search_path`: an unqualified name reads the schema's own
//! table, never a temporary or lookalike one.

use std::time::Duration;

use sqlx::Row;
use sqlx::postgres::PgConnection;

/// The longest a connection serves before the pool replaces it (and checks
/// its role again).
pub const CONNECTION_LIFETIME: Duration = Duration::from_mins(5);

/// A write a profile allows on one table. Reading is always required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Write {
    Insert,
    Update,
    Delete,
}

/// One table a role must reach, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableGrant {
    pub table: &'static str,
    /// The writes the role holds on the whole table; any other write, or one
    /// held on only some columns, is refused.
    pub writes: &'static [Write],
    /// Whether the table must hold row security.
    pub row_security: bool,
}

/// Everything a store's role holds: these tables, as granted, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleProfile {
    pub tables: &'static [TableGrant],
}

/// What makes a role unfit to serve a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleProblem {
    Superuser,
    BypassesRowSecurity,
    CreatesRoles,
    CreatesDatabases,
    Replicates,
    /// The role may create in some schema of the database, not only its own.
    CreatesInSchema,
    /// The role may create schemas in the database.
    CreatesSchemas,
    /// The role may create temporary tables (`TEMPORARY` on the database, which
    /// PostgreSQL grants to `PUBLIC` unless it is revoked).
    CreatesTemporaryTables,
    /// The role owns some object in the database (large objects included), and
    /// holds every right on it.
    OwnsObjects,
    /// The role holds a privilege on this many relations or sequences besides
    /// its profile's tables (`MAINTAIN` on PostgreSQL 17 included).
    ReachesOtherRelations(u32),
    /// The role may call a `SECURITY DEFINER` function, which runs with its
    /// owner's rights rather than the role's.
    CallsDefinerFunctions,
    CannotCallRequestPrincipal,
    /// The connection's schema is not the store's: the schema is missing, or
    /// the role cannot use it.
    SchemaNotPinned,
    MissingTable(&'static str),
    CannotRead(&'static str),
    /// The role holds a write its profile does not allow on the table.
    MayWrite(&'static str),
    /// The role lacks a write its profile needs on the whole table.
    CannotWrite(&'static str),
    /// The role owns the table, or acts with its owner's privileges, and so
    /// passes the table's row security.
    Owns(&'static str),
    RowSecurityOff(&'static str),
    /// The role is a member of another role, so it can act with that role's
    /// privileges and attributes (`SET ROLE`), which this check does not follow.
    MemberOfRole,
}

/// A role refused on a connection the pool opened: carried through sqlx's
/// error so the store can report it as a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleRefused(pub Vec<RoleProblem>);

impl std::fmt::Display for RoleRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "the store's role is refused: {:?}", self.0)
    }
}

impl std::error::Error for RoleRefused {}

/// Whether `schema` can be pinned as written: a plain lower-case identifier.
#[must_use]
pub fn is_schema_name(schema: &str) -> bool {
    let mut characters = schema.chars();
    schema.len() <= 63
        && characters
            .next()
            .is_some_and(|first| first == '_' || first.is_ascii_lowercase())
        && characters.all(|c| c == '_' || c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// The `search_path` a store's connection starts with.
#[must_use]
pub fn search_path(schema: &str) -> String {
    format!("{schema}, pg_temp")
}

/// What the role is and holds across the whole database, outside the system
/// schemas. `$1` names the profile's tables, which the table check reads apart;
/// `$2` names the schema the connection must be pinned to and `$3` the
/// search path it starts with. Nothing here asks for `current_schema()`: on a
/// path whose only schema is `pg_temp` that would create the temporary schema,
/// which a role without `TEMPORARY` cannot.
const ROLE_ATTRIBUTES: &str = "SELECT r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolreplication,
       EXISTS (SELECT 1 FROM pg_namespace n
                WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                  AND has_schema_privilege(n.oid, 'CREATE')) AS creates,
       has_database_privilege(current_database(), 'CREATE') AS creates_schemas,
       has_database_privilege(current_database(), 'TEMPORARY') AS temporary,
       EXISTS (SELECT 1 FROM pg_class c WHERE c.relowner = r.oid
               UNION ALL SELECT 1 FROM pg_namespace n WHERE n.nspowner = r.oid
               UNION ALL SELECT 1 FROM pg_proc p WHERE p.proowner = r.oid
               UNION ALL SELECT 1 FROM pg_type t WHERE t.typowner = r.oid
               UNION ALL SELECT 1 FROM pg_largeobject_metadata l WHERE l.lomowner = r.oid) AS owns_objects,
       (SELECT count(*)::int4 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
           AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
           AND NOT (n.nspname = $2 AND c.relname = ANY($1::text[]))
           AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege(c.oid, 'USAGE, SELECT, UPDATE')
                    ELSE has_table_privilege(c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
                         OR has_any_column_privilege(c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                         OR CASE WHEN current_setting('server_version_num')::int >= 170000
                                 THEN has_table_privilege(c.oid, 'MAINTAIN') ELSE false END END) AS other_relations,
       EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE p.prosecdef AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                  AND has_function_privilege(p.oid, 'EXECUTE')) AS calls_definer,
       EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid) AS member,
       CASE WHEN to_regprocedure('nv_request_principal()') IS NULL THEN false
            ELSE has_function_privilege(to_regprocedure('nv_request_principal()'), 'EXECUTE') END AS calls,
       NOT EXISTS (SELECT 1 FROM pg_namespace n WHERE n.nspname = $2 AND has_schema_privilege(n.oid, 'USAGE'))
         OR current_setting('search_path') IS DISTINCT FROM $3 AS unpinned
  FROM pg_roles r WHERE r.rolname = current_user";

/// One table's grants as the role holds them, the table named in the pinned
/// schema (`$2`), never through the search path. A column grant counts as the
/// table's (`has_any_column_privilege` sees both), so `*_any` is whether the
/// role can write at all and `*_table` whether it can write the whole row.
/// `MAINTAIN` (PostgreSQL 17) lets a role lock a table; it counts as more than
/// any profile allows. Ownership counts a membership the role does not inherit.
const TABLE_PRIVILEGES: &str = "SELECT c.oid IS NOT NULL AS present,
       COALESCE(has_table_privilege(c.oid, 'SELECT'), false) AS reads,
       COALESCE(has_any_column_privilege(c.oid, 'INSERT'), false) AS insert_any,
       COALESCE(has_table_privilege(c.oid, 'INSERT'), false) AS insert_table,
       COALESCE(has_any_column_privilege(c.oid, 'UPDATE'), false) AS update_any,
       COALESCE(has_table_privilege(c.oid, 'UPDATE'), false) AS update_table,
       COALESCE(has_table_privilege(c.oid, 'DELETE'), false) AS delete_table,
       COALESCE(has_table_privilege(c.oid, 'TRUNCATE, REFERENCES, TRIGGER'), false)
         OR COALESCE(has_any_column_privilege(c.oid, 'REFERENCES'), false)
         OR CASE WHEN c.oid IS NOT NULL AND current_setting('server_version_num')::int >= 170000
                 THEN has_table_privilege(c.oid, 'MAINTAIN') ELSE false END AS beyond,
       COALESCE(pg_has_role(c.relowner, 'MEMBER'), false) AS owns,
       COALESCE(c.relrowsecurity, false) AS row_security
  FROM (SELECT to_regclass(format('%I.%I', $2::text, $1::text)) AS oid) t LEFT JOIN pg_class c ON c.oid = t.oid";

/// Every way the role this connection runs as falls outside `profile`, on a
/// connection that must be pinned to `schema`. Empty means it holds.
///
/// # Errors
///
/// The database's error when the check could not be made.
pub async fn problems(
    connection: &mut PgConnection,
    profile: &RoleProfile,
    schema: &str,
) -> Result<Vec<RoleProblem>, sqlx::Error> {
    let mut found = Vec::new();
    let names: Vec<&str> = profile.tables.iter().map(|grant| grant.table).collect();
    let row = sqlx::query(ROLE_ATTRIBUTES)
        .bind(names)
        .bind(schema)
        .bind(search_path(schema))
        .fetch_one(&mut *connection)
        .await?;
    for (column, problem) in [
        ("rolsuper", RoleProblem::Superuser),
        ("rolbypassrls", RoleProblem::BypassesRowSecurity),
        ("rolcreaterole", RoleProblem::CreatesRoles),
        ("rolcreatedb", RoleProblem::CreatesDatabases),
        ("rolreplication", RoleProblem::Replicates),
        ("creates", RoleProblem::CreatesInSchema),
        ("creates_schemas", RoleProblem::CreatesSchemas),
        ("temporary", RoleProblem::CreatesTemporaryTables),
        ("owns_objects", RoleProblem::OwnsObjects),
        ("calls_definer", RoleProblem::CallsDefinerFunctions),
        ("member", RoleProblem::MemberOfRole),
        ("unpinned", RoleProblem::SchemaNotPinned),
    ] {
        if row.try_get::<bool, _>(column)? {
            found.push(problem);
        }
    }
    let others = row.try_get::<i32, _>("other_relations")?;
    if others > 0 {
        found.push(RoleProblem::ReachesOtherRelations(
            u32::try_from(others).unwrap_or(u32::MAX),
        ));
    }
    if !row.try_get::<bool, _>("calls")? {
        found.push(RoleProblem::CannotCallRequestPrincipal);
    }
    for grant in profile.tables {
        let row = sqlx::query(TABLE_PRIVILEGES)
            .bind(grant.table)
            .bind(schema)
            .fetch_one(&mut *connection)
            .await?;
        let flag = |column: &str| row.try_get::<bool, _>(column);
        if !flag("present")? {
            found.push(RoleProblem::MissingTable(grant.table));
            continue;
        }
        if !flag("reads")? {
            found.push(RoleProblem::CannotRead(grant.table));
        }
        let allows = |write| grant.writes.contains(&write);
        let beyond = flag("beyond")?
            || (flag("insert_any")? && !allows(Write::Insert))
            || (flag("update_any")? && !allows(Write::Update))
            || (flag("delete_table")? && !allows(Write::Delete))
            || (allows(Write::Insert) && flag("insert_any")? && !flag("insert_table")?)
            || (allows(Write::Update) && flag("update_any")? && !flag("update_table")?);
        if beyond {
            found.push(RoleProblem::MayWrite(grant.table));
        }
        let lacks = (allows(Write::Insert) && !flag("insert_any")?)
            || (allows(Write::Update) && !flag("update_any")?)
            || (allows(Write::Delete) && !flag("delete_table")?);
        if lacks {
            found.push(RoleProblem::CannotWrite(grant.table));
        }
        if flag("owns")? {
            found.push(RoleProblem::Owns(grant.table));
        }
        if grant.row_security && !flag("row_security")? {
            found.push(RoleProblem::RowSecurityOff(grant.table));
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::{is_schema_name, search_path};

    #[test]
    fn only_a_plain_identifier_is_pinned() {
        for good in ["public", "nv_app", "_x9"] {
            assert!(is_schema_name(good), "{good}");
        }
        let long = "a".repeat(64);
        for bad in [
            "",
            "Public",
            "9x",
            "a-b",
            "a b",
            "a,pg_catalog",
            "\"x\"",
            &long,
        ] {
            assert!(!is_schema_name(bad), "{bad}");
        }
        assert_eq!(search_path("public"), "public, pg_temp");
    }
}
