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
//! The role the store connects as must read the four tables, and the record of
//! migrations the schema is held to (`schema.rs`), and do no more
//! (`role::READER` is checked at start and on every connection the pool opens):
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
use sqlx::postgres::{PgConnectOptions, PgConnection, PgPool, PgPoolOptions, PgRow, PgSslMode};
use sqlx::{Connection, Postgres, Row};

pub mod activity;
pub mod advisories;
pub mod assets;
pub mod assurance;
mod assurance_record;
mod assurance_view;
pub mod changes;
pub mod dependencies;
pub mod findings;
pub mod head;
pub mod inventory;
pub mod investigation;
mod lists;
pub mod lookups;
pub mod period;
pub mod posture;
pub mod provenance;
pub mod relationships;
pub mod role;
pub mod scans;
pub mod schema;
pub mod site_findings;
pub mod sites;
mod told;
pub mod trends;
pub mod watch;

pub use role::{RoleProblem, RoleProfile, RoleRefused, TableGrant, Write};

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
    /// The address names a database beyond this host without `sslmode=verify-full`.
    Transport,
    /// The database could not be reached, refused, or answered with an error.
    Unavailable,
    /// No connection came free within the bound.
    Exhausted,
    /// The read, or one of its statements, outran its bound.
    TimedOut,
    /// The role may do more than read what the authority reads.
    Role(Vec<RoleProblem>),
    /// A migration holds the migration runner's lock: the asset store writes
    /// nothing, and neither store starts, until it ends.
    Migrating,
    /// The newest migration the database records (if any) is not the one
    /// this build was made for, [`schema::SCHEMA`].
    Schema(Option<String>),
    /// The newest migration is this build's, and the record beneath it is
    /// not: one is missing, or was applied with another checksum
    /// ([`schema::SCHEMA_DIGESTS`]).
    SchemaRecord,
}

impl StoreError {
    /// Whether the database is another build's, as it stays until it is
    /// migrated or the plane is replaced: not a migration still running.
    #[must_use]
    pub const fn schema_moved(&self) -> bool {
        matches!(self, Self::Schema(_) | Self::SchemaRecord)
    }
}

/// The authority's reads: the four tables, read only, the workspace tables
/// under row security, and the record of migrations it holds the schema to.
pub const READER: RoleProfile = RoleProfile {
    tables: &[
        TableGrant {
            table: "nv_account_sessions",
            writes: &[],
            row_security: false,
        },
        TableGrant {
            table: "nv_identity_principals",
            writes: &[],
            row_security: false,
        },
        TableGrant {
            table: "nv_account_workspaces",
            writes: &[],
            row_security: true,
        },
        TableGrant {
            table: "nv_account_workspace_members",
            writes: &[],
            row_security: true,
        },
        TableGrant {
            table: "nv_schema_migrations",
            writes: &[],
            row_security: false,
        },
    ],
};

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

/// A database beyond this host is reached only over TLS that verifies the
/// server's certificate and its name (`sslmode=verify-full`, the platform's
/// roots or the `sslrootcert` the address names); a loopback address or a
/// local socket may go without, for local qualification.
fn transport_holds(options: &PgConnectOptions) -> bool {
    let host = options
        .get_host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let loopback = |text: &str| {
        text.parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    };
    // A `hostaddr` (in the address or PGHOSTADDR) is where sqlx connects,
    // whatever the host says, so it too must be this host.
    let elsewhere = sqlx::ConnectOptions::to_url_lossy(options)
        .query_pairs()
        .any(|(key, value)| key == "hostaddr" && !loopback(&value));
    let local = !elsewhere
        && (options.get_socket().is_some()
            || host.eq_ignore_ascii_case("localhost")
            || loopback(host));
    local || matches!(options.get_ssl_mode(), PgSslMode::VerifyFull)
}

/// A store's connection options and its lazy pool: every connection pinned to
/// `schema` (`pg_temp` last), bounded by `limits`, read-only by default when
/// `read_only`, and held to `profile` as the pool opens it. A connection whose
/// role falls outside the profile is closed before it serves; the pool tries
/// again until its acquire bound and then refuses.
pub(crate) fn pool(
    address: &str,
    schema: &str,
    limits: Limits,
    read_only: bool,
    profile: &'static RoleProfile,
) -> Result<(PgConnectOptions, PgPool), StoreError> {
    if !limits.are_bounds() || !role::is_schema_name(schema) {
        return Err(StoreError::Configuration);
    }
    let bound = limits.statement.as_millis().to_string();
    let mut settings = vec![
        ("search_path", role::search_path(schema)),
        ("statement_timeout", bound.clone()),
        ("lock_timeout", bound.clone()),
        ("idle_in_transaction_session_timeout", bound),
        // Compiling a statement can take longer than its whole bound, and a long queue's plan costs enough to ask for it.
        ("jit", "off".to_owned()),
    ];
    if read_only {
        settings.push(("default_transaction_read_only", "on".to_owned()));
    }
    let options = PgConnectOptions::from_str(address)
        .map_err(|_| StoreError::Configuration)?
        .application_name(APPLICATION_NAME)
        .options(settings);
    if !transport_holds(&options) {
        return Err(StoreError::Transport);
    }
    let pinned = schema.to_owned();
    let pool = PgPoolOptions::new()
        .max_connections(limits.max_connections)
        .min_connections(0)
        .acquire_timeout(limits.acquire)
        .idle_timeout(Some(Duration::from_secs(60)))
        .max_lifetime(Some(role::CONNECTION_LIFETIME))
        .after_connect(move |connection, _| {
            let schema = pinned.clone();
            Box::pin(async move {
                let found = role::problems(connection, profile, &schema).await?;
                if found.is_empty() {
                    Ok(())
                } else {
                    Err(sqlx::Error::Configuration(Box::new(RoleRefused(found))))
                }
            })
        })
        .connect_lazy_with(options.clone());
    Ok((options, pool))
}

/// [`role::problems`] on a connection of its own, outside any pool.
pub(crate) async fn verify(
    options: &PgConnectOptions,
    profile: &RoleProfile,
    schema: &str,
) -> Result<(), StoreError> {
    let mut connection: PgConnection = PgConnection::connect_with(options)
        .await
        .map_err(|e| classify(&e))?;
    let found = role::problems(&mut connection, profile, schema).await;
    let _ = connection.close().await;
    match found.map_err(|e| classify(&e))? {
        problems if problems.is_empty() => Ok(()),
        problems => Err(StoreError::Role(problems)),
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
    options: PgConnectOptions,
    schema: String,
    limits: Limits,
}

impl AuthorityStore {
    /// A store that connects when it first reads, in the `public` schema.
    ///
    /// # Errors
    ///
    /// As [`AuthorityStore::connect_lazy_in`].
    pub fn connect_lazy(address: &str, limits: Limits) -> Result<Self, StoreError> {
        Self::connect_lazy_in(address, "public", limits)
    }

    /// A store that connects when it first reads, with every connection
    /// pinned to `schema`. Its connections default to read-only transactions,
    /// carry the statement, lock and idle bounds, and are each held to
    /// [`READER`] before they serve.
    ///
    /// # Errors
    ///
    /// [`StoreError::Configuration`] when the address is not a PostgreSQL
    /// address, the schema not a plain identifier, or the limits not bounds.
    pub fn connect_lazy_in(
        address: &str,
        schema: &str,
        limits: Limits,
    ) -> Result<Self, StoreError> {
        let (options, pool) = pool(address, schema, limits, true, &READER)?;
        Ok(Self {
            pool,
            options,
            schema: schema.to_owned(),
            limits,
        })
    }

    /// Whether the role the store connects as reads the four tables and does
    /// no more, on a connection of its own (the pool checks each of its own as
    /// it opens them). Called before the store serves.
    ///
    /// # Errors
    ///
    /// [`StoreError::Role`] with every problem found; any other
    /// [`StoreError`] when the check could not be made.
    pub async fn verify_role(&self) -> Result<(), StoreError> {
        verify(&self.options, &READER, &self.schema).await
    }

    /// Whether the database holds exactly the migrations this build was made
    /// with ([`schema::SCHEMA_DIGESTS`]), with none running. Called before the
    /// store serves, and again while it does: a decision reads four tables
    /// whose meaning a later migration may change.
    ///
    /// # Errors
    ///
    /// [`StoreError::Migrating`], [`StoreError::Schema`] or
    /// [`StoreError::SchemaRecord`]; any other [`StoreError`] when it could
    /// not be read.
    pub async fn verify_schema(&self) -> Result<(), StoreError> {
        let check = async {
            let mut custody = Custody {
                connection: self.pool.acquire().await.map_err(|e| classify(&e))?,
                settled: false,
            };
            let found = async {
                // Not a snapshot: the record is read after the lock is held.
                sqlx::raw_sql("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY")
                    .execute(&mut *custody.connection)
                    .await?;
                let found = schema::problem(&mut custody.connection, schema::Gate::Refuse).await?;
                sqlx::raw_sql("COMMIT")
                    .execute(&mut *custody.connection)
                    .await?;
                Ok(found)
            }
            .await
            .map_err(|e: sqlx::Error| classify(&e))?;
            custody.settle();
            found.map_or(Ok(()), Err)
        };
        tokio::time::timeout(self.limits.read, check)
            .await
            .unwrap_or(Err(StoreError::TimedOut))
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
