//! The native authority's PostgreSQL reads (Genesis NX-3, ADR-111).
//!
//! One request is one read-only snapshot: a `REPEATABLE READ READ ONLY`
//! transaction reads the session the presented value names (with its
//! principal's standing), the rows of its logical session when the value
//! names a lineage, and, only when the session admits, the membership of its
//! principal in the workspace its own row names. Every statement is
//! parameterised; nothing from the request but the value's digest and lineage
//! reaches the database. The decisions are `nv_authority`'s; this crate reads.
//!
//! A connection goes back to the pool only once its `COMMIT` has been seen to
//! complete. A read that fails, outruns its bound or is dropped part-way
//! closes its connection instead, so no later read can meet a transaction, or
//! a request principal, left behind: the native counterpart of the TypeScript
//! server's quarantine (`apps/api/src/platform/persistence/transactions.ts`).
//!
//! The role the store connects as must read the four tables and do no more:
//! [`AuthorityStore::verify_role`] refuses a role that could write them (by a
//! table or a column grant), owns them, creates in the schema, passes row
//! security, is a superuser, or is a member of any other role; and one that
//! reaches anything else in the database: another relation or sequence, a
//! schema it may create in, an object it owns, or a definer function. Row
//! security on the workspace tables is a second wall, not the first: the
//! membership read names the session's principal and workspace itself.
//!
//! Where the TypeScript reference would read an instant that is not finite
//! (no row the server writes has one), this store reads the row as absent:
//! it refuses where the reference might admit, never the reverse.

use std::str::FromStr;
use std::time::Duration;

use nv_authority::session::{
    Authentication, Instant, PrincipalStatus, SessionFacts, SessionRow, SessionValue,
    SignedOutReason, Standing, authenticate,
};
use nv_authority::workspace::{Membership, WorkspaceDecision, decide_workspace};
use sqlx::pool::PoolConnection;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgRow};
use sqlx::{Postgres, Row};

/// The name the store's connections carry in `pg_stat_activity`.
pub const APPLICATION_NAME: &str = "nv-native-authority";

/// The bounds every read is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connections the store may hold at once.
    pub max_connections: u32,
    /// How long a read waits for a free connection.
    pub acquire: Duration,
    /// The database's own bound on one statement, on one lock wait, and on a
    /// transaction left idle.
    pub statement: Duration,
    /// The whole read, from asking for a connection to its commit.
    pub read: Duration,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        max_connections: 4,
        acquire: Duration::from_secs(2),
        statement: Duration::from_secs(2),
        read: Duration::from_secs(3),
    };

    fn are_bounds(self) -> bool {
        self.max_connections > 0
            && self.acquire.as_millis() > 0
            && self.statement.as_millis() > 0
            && self.read.as_millis() > 0
            && self.statement.as_millis() <= u128::from(u32::MAX)
    }
}

/// Why the store gave no decision. Each is a refusal to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The address is not a PostgreSQL address, or the limits are not bounds.
    Configuration,
    /// The database could not be reached, refused, or answered with an error.
    Unavailable,
    /// No connection came free within the bound.
    Exhausted,
    /// The read, or one of its statements, outran its bound.
    TimedOut,
    /// The role may do more than read what the authority reads.
    Role(Vec<RoleProblem>),
}

/// What makes a role unfit to serve the authority's reads.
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
    /// The role owns some object in the database, and holds every right on it.
    OwnsObjects,
    /// The role holds a privilege on this many relations or sequences besides
    /// the four tables it reads.
    ReachesOtherRelations(u32),
    /// The role may call a `SECURITY DEFINER` function, which runs with its
    /// owner's rights rather than the role's.
    CallsDefinerFunctions,
    CannotCallRequestPrincipal,
    MissingTable(&'static str),
    CannotRead(&'static str),
    MayWrite(&'static str),
    /// The role owns the table, or acts with its owner's privileges, and so
    /// passes the table's row security.
    Owns(&'static str),
    RowSecurityOff(&'static str),
    /// The role is a member of another role, so it can act with that role's
    /// privileges and attributes (`SET ROLE`), which this check does not follow.
    MemberOfRole,
}

/// The tables the authority reads, and whether each must hold row security.
const TABLES: [(&str, bool); 4] = [
    ("nv_account_sessions", false),
    ("nv_identity_principals", false),
    ("nv_account_workspaces", true),
    ("nv_account_workspace_members", true),
];

/// What the role is and holds across the whole database, outside the system
/// schemas. `$1` names the four tables, which the table check reads apart.
const ROLE_ATTRIBUTES: &str = "SELECT r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolreplication,
       EXISTS (SELECT 1 FROM pg_namespace n
                WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                  AND has_schema_privilege(n.oid, 'CREATE')) AS creates,
       has_database_privilege(current_database(), 'CREATE') AS creates_schemas,
       EXISTS (SELECT 1 FROM pg_class c WHERE c.relowner = r.oid
               UNION ALL SELECT 1 FROM pg_namespace n WHERE n.nspowner = r.oid
               UNION ALL SELECT 1 FROM pg_proc p WHERE p.proowner = r.oid
               UNION ALL SELECT 1 FROM pg_type t WHERE t.typowner = r.oid) AS owns_objects,
       (SELECT count(*)::int4 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
           AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
           AND NOT (n.nspname = current_schema() AND c.relname = ANY($1::text[]))
           AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege(c.oid, 'USAGE, SELECT, UPDATE')
                    ELSE has_table_privilege(c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
                         OR has_any_column_privilege(c.oid, 'SELECT, INSERT, UPDATE, REFERENCES') END) AS other_relations,
       EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE p.prosecdef AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                  AND has_function_privilege(p.oid, 'EXECUTE')) AS calls_definer,
       EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid) AS member,
       CASE WHEN to_regprocedure('nv_request_principal()') IS NULL THEN false
            ELSE has_function_privilege(to_regprocedure('nv_request_principal()'), 'EXECUTE') END AS calls
  FROM pg_roles r WHERE r.rolname = current_user";

/// `MAINTAIN` (PostgreSQL 17) lets a role lock a table; it counts as more than reading.
/// `has_table_privilege` does not see a grant on columns, so those are asked
/// separately; ownership counts a membership the role does not inherit.
const TABLE_PRIVILEGES: &str = "SELECT c.oid IS NOT NULL AS present,
       COALESCE(has_table_privilege(c.oid, 'SELECT'), false) AS reads,
       COALESCE(has_table_privilege(c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'), false)
         OR COALESCE(has_any_column_privilege(c.oid, 'INSERT, UPDATE, REFERENCES'), false)
         OR (current_setting('server_version_num')::int >= 170000
             AND COALESCE(has_table_privilege(c.oid, 'MAINTAIN'), false)) AS writes,
       COALESCE(pg_has_role(c.relowner, 'MEMBER'), false) AS owns,
       COALESCE(c.relrowsecurity, false) AS row_security
  FROM (SELECT to_regclass($1) AS oid) t LEFT JOIN pg_class c ON c.oid = t.oid";

const SNAPSHOT_BEGIN: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

const SNAPSHOT_CLOCK: &str = "SELECT (extract(epoch FROM now()) * 1000000)::int8";

/// A session row with its principal's standing. Instants are read as
/// microseconds and as the text the TypeScript server writes for them
/// (`toISOString` of what node-pg reads: milliseconds, truncated). An instant
/// that is not finite reads as `NULL`.
macro_rules! session_select {
    () => {
        "SELECT s.principal_id::text AS principal_id, s.workspace_id::text AS workspace_id, s.session_epoch,
       p.status, p.session_epoch AS principal_epoch,
       CASE WHEN isfinite(s.expires_at) THEN (extract(epoch FROM s.expires_at) * 1000000)::int8 END AS expires_micros,
       s.verified_until = '-infinity'::timestamptz AS replaced,
       CASE WHEN isfinite(s.verified_until) THEN (extract(epoch FROM s.verified_until) * 1000000)::int8 END AS verified_micros,
       CASE WHEN isfinite(s.expires_at)
            THEN to_char(s.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') END AS expires_text,
       CASE WHEN isfinite(s.verified_until)
            THEN to_char(s.verified_until AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') END AS verified_text
  FROM nv_account_sessions s LEFT JOIN nv_identity_principals p ON p.principal_id = s.principal_id"
    };
}

const SESSION_BY_VALUE: &str = concat!(session_select!(), " WHERE s.session_hash = $1");

/// The rows of a logical session that could still be live. It has one by
/// construction (a confirmation removes the row it replaces); the bound keeps
/// a damaged table from making a read unbounded.
const SESSION_BY_LINEAGE: &str = concat!(
    session_select!(),
    " WHERE s.lineage = $1 AND s.expires_at > now() AND s.verified_until <> '-infinity'::timestamptz
 ORDER BY s.session_hash LIMIT 16"
);

const ACT_FOR: &str = "SELECT set_config('nv.request_principal', $1, true)";

/// `WORKSPACE_OF` in account-sessions.ts, with the principal named as well as set.
const MEMBERSHIP: &str = "SELECT w.workspace_id::text AS workspace_id, m.principal_id::text AS principal_id, w.kind, m.role,
       CASE WHEN isfinite(w.created_at)
            THEN to_char(w.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') END AS created_text
  FROM nv_account_workspaces w
  JOIN nv_account_workspace_members m ON m.workspace_id = w.workspace_id AND m.principal_id = $1::uuid
 WHERE w.workspace_id = $2::uuid";

/// A pooled connection held for one read. Dropped before [`Custody::settle`],
/// whether by an error, a timeout or a cancelled caller, it is closed rather
/// than given back: its transaction may still be open.
struct Custody {
    connection: PoolConnection<Postgres>,
    settled: bool,
}

impl Custody {
    fn settle(mut self) {
        self.settled = true;
    }
}

impl Drop for Custody {
    fn drop(&mut self) {
        if !self.settled {
            self.connection.close_on_drop();
        }
    }
}

fn classify(error: &sqlx::Error) -> StoreError {
    match error {
        sqlx::Error::PoolTimedOut => StoreError::Exhausted,
        // query_canceled (statement_timeout), lock_not_available (lock_timeout).
        sqlx::Error::Database(database)
            if matches!(database.code().as_deref(), Some("57014" | "55P03")) =>
        {
            StoreError::TimedOut
        }
        _ => StoreError::Unavailable,
    }
}

/// A session row as the snapshot read it; `None` when an instant the decision
/// needs is not finite.
fn session_row(row: &PgRow) -> Result<Option<SessionRow>, sqlx::Error> {
    let status: Option<String> = row.try_get("status")?;
    let principal_epoch: Option<i64> = row.try_get("principal_epoch")?;
    let expires: Option<i64> = row.try_get("expires_micros")?;
    let replaced: bool = row.try_get("replaced")?;
    let verified: Option<i64> = row.try_get("verified_micros")?;
    let Some(expires) = expires else {
        return Ok(None);
    };
    let verified_until = if replaced {
        None
    } else {
        match verified {
            Some(micros) => Some(Instant::from_micros(micros)),
            None => return Ok(None),
        }
    };
    Ok(Some(SessionRow {
        principal_id: row.try_get("principal_id")?,
        workspace_id: row.try_get("workspace_id")?,
        session_epoch: row.try_get("session_epoch")?,
        standing: status.zip(principal_epoch).map(|(status, epoch)| Standing {
            status: PrincipalStatus::from_text(&status),
            session_epoch: epoch,
        }),
        expires_at: Instant::from_micros(expires),
        verified_until,
        expires_at_text: row
            .try_get::<Option<String>, _>("expires_text")?
            .unwrap_or_default(),
        verified_until_text: row
            .try_get::<Option<String>, _>("verified_text")?
            .unwrap_or_default(),
    }))
}

fn membership(row: &PgRow) -> Result<Membership, sqlx::Error> {
    Ok(Membership {
        workspace_id: row.try_get("workspace_id")?,
        principal_id: row.try_get("principal_id")?,
        kind: row.try_get("kind")?,
        role: row.try_get("role")?,
        created_at_text: row
            .try_get::<Option<String>, _>("created_text")?
            .unwrap_or_default(),
    })
}

/// The authority's reads over a bounded pool.
#[derive(Debug, Clone)]
pub struct AuthorityStore {
    pool: PgPool,
    limits: Limits,
}

impl AuthorityStore {
    /// A store that connects when it first reads. Its connections default to
    /// read-only transactions and carry the statement, lock and idle bounds.
    ///
    /// # Errors
    ///
    /// [`StoreError::Configuration`] when the address is not a PostgreSQL
    /// address or the limits are not bounds.
    pub fn connect_lazy(address: &str, limits: Limits) -> Result<Self, StoreError> {
        if !limits.are_bounds() {
            return Err(StoreError::Configuration);
        }
        let bound = limits.statement.as_millis().to_string();
        let options = PgConnectOptions::from_str(address)
            .map_err(|_| StoreError::Configuration)?
            .application_name(APPLICATION_NAME)
            .options([
                ("default_transaction_read_only", "on".to_owned()),
                ("statement_timeout", bound.clone()),
                ("lock_timeout", bound.clone()),
                ("idle_in_transaction_session_timeout", bound),
            ]);
        let pool = PgPoolOptions::new()
            .max_connections(limits.max_connections)
            .min_connections(0)
            .acquire_timeout(limits.acquire)
            .idle_timeout(Some(Duration::from_secs(60)))
            .max_lifetime(Some(Duration::from_mins(30)))
            .connect_lazy_with(options);
        Ok(Self { pool, limits })
    }

    /// Whether the role the store connects as reads the four tables and does
    /// no more. Called once before the store serves.
    ///
    /// # Errors
    ///
    /// [`StoreError::Role`] with every problem found; any other
    /// [`StoreError`] when the check could not be made.
    pub async fn verify_role(&self) -> Result<(), StoreError> {
        let mut problems = Vec::new();
        let mut connection = self.pool.acquire().await.map_err(|e| classify(&e))?;
        let names: Vec<&str> = TABLES.iter().map(|(table, _)| *table).collect();
        let row = sqlx::query(ROLE_ATTRIBUTES)
            .bind(names)
            .fetch_one(&mut *connection)
            .await
            .map_err(|e| classify(&e))?;
        let flag = |column: &str| row.try_get::<bool, _>(column).map_err(|e| classify(&e));
        for (column, problem) in [
            ("rolsuper", RoleProblem::Superuser),
            ("rolbypassrls", RoleProblem::BypassesRowSecurity),
            ("rolcreaterole", RoleProblem::CreatesRoles),
            ("rolcreatedb", RoleProblem::CreatesDatabases),
            ("rolreplication", RoleProblem::Replicates),
            ("creates", RoleProblem::CreatesInSchema),
            ("creates_schemas", RoleProblem::CreatesSchemas),
            ("owns_objects", RoleProblem::OwnsObjects),
            ("calls_definer", RoleProblem::CallsDefinerFunctions),
            ("member", RoleProblem::MemberOfRole),
        ] {
            if flag(column)? {
                problems.push(problem);
            }
        }
        let others = row
            .try_get::<i32, _>("other_relations")
            .map_err(|e| classify(&e))?;
        if others > 0 {
            problems.push(RoleProblem::ReachesOtherRelations(
                u32::try_from(others).unwrap_or(u32::MAX),
            ));
        }
        if !flag("calls")? {
            problems.push(RoleProblem::CannotCallRequestPrincipal);
        }
        for (table, guarded) in TABLES {
            let row = sqlx::query(TABLE_PRIVILEGES)
                .bind(table)
                .fetch_one(&mut *connection)
                .await
                .map_err(|e| classify(&e))?;
            let flag = |column: &str| row.try_get::<bool, _>(column).map_err(|e| classify(&e));
            if !flag("present")? {
                problems.push(RoleProblem::MissingTable(table));
                continue;
            }
            if !flag("reads")? {
                problems.push(RoleProblem::CannotRead(table));
            }
            if flag("writes")? {
                problems.push(RoleProblem::MayWrite(table));
            }
            if flag("owns")? {
                problems.push(RoleProblem::Owns(table));
            }
            if guarded && !flag("row_security")? {
                problems.push(RoleProblem::RowSecurityOff(table));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(StoreError::Role(problems))
        }
    }

    /// The decision for a request that presented `value` (the session
    /// cookie's value, or `None`), from one snapshot.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`] when no snapshot could be read within the bounds;
    /// the caller refuses.
    pub async fn decide(&self, value: Option<&str>) -> Result<WorkspaceDecision, StoreError> {
        let Some(presented) = value else {
            return Ok(WorkspaceDecision::SignedOut(SignedOutReason::NoValue));
        };
        let Some(value) = SessionValue::parse(presented) else {
            return Ok(WorkspaceDecision::SignedOut(SignedOutReason::Malformed));
        };
        tokio::time::timeout(self.limits.read, self.snapshot(&value))
            .await
            .unwrap_or(Err(StoreError::TimedOut))
    }

    async fn snapshot(&self, value: &SessionValue) -> Result<WorkspaceDecision, StoreError> {
        let mut custody = Custody {
            connection: self.pool.acquire().await.map_err(|e| classify(&e))?,
            settled: false,
        };
        let decision = Self::read(&mut custody.connection, value)
            .await
            .map_err(|e| classify(&e))?;
        sqlx::raw_sql("COMMIT")
            .execute(&mut *custody.connection)
            .await
            .map_err(|e| classify(&e))?;
        custody.settle();
        Ok(decision)
    }

    async fn read(
        connection: &mut PoolConnection<Postgres>,
        value: &SessionValue,
    ) -> Result<WorkspaceDecision, sqlx::Error> {
        sqlx::raw_sql(SNAPSHOT_BEGIN)
            .execute(&mut **connection)
            .await?;
        let now: i64 = sqlx::query_scalar(SNAPSHOT_CLOCK)
            .fetch_one(&mut **connection)
            .await?;
        let by_value = match sqlx::query(SESSION_BY_VALUE)
            .bind(value.digest())
            .fetch_optional(&mut **connection)
            .await?
        {
            Some(row) => session_row(&row)?,
            None => None,
        };
        let mut by_lineage = Vec::new();
        if let Some(lineage) = value.lineage() {
            for row in sqlx::query(SESSION_BY_LINEAGE)
                .bind(lineage)
                .fetch_all(&mut **connection)
                .await?
            {
                by_lineage.extend(session_row(&row)?);
            }
        }
        let authentication = authenticate(&SessionFacts {
            now: Instant::from_micros(now),
            by_value,
            by_lineage,
        });
        let member = match &authentication {
            Authentication::Admitted(session) => {
                sqlx::query(ACT_FOR)
                    .bind(&session.principal_id)
                    .execute(&mut **connection)
                    .await?;
                match sqlx::query(MEMBERSHIP)
                    .bind(&session.principal_id)
                    .bind(&session.workspace_id)
                    .fetch_optional(&mut **connection)
                    .await?
                {
                    Some(row) => Some(membership(&row)?),
                    None => None,
                }
            }
            _ => None,
        };
        Ok(decide_workspace(&authentication, member.as_ref()))
    }
}
