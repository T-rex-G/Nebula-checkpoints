//! The scratch database every PostgreSQL test of the store builds on: a
//! database of the test's own on the service `NV_TEST_DATABASE_URL` names,
//! built from `db/migrations` and provisioned as ADR-111 says, with roles made
//! for it. Every row is synthetic; the database and roles are dropped at the end.
// Each test binary uses part of this module.
#![allow(dead_code)]

pub(crate) mod lived;
pub(crate) mod scanned;

use std::error::Error;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nv_authority::session::SessionValue;
use nv_authority_pg::Limits;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{AssertSqlSafe, Connection, Row};

pub(crate) type Failure = Box<dyn Error + Send + Sync>;
pub(crate) type Outcome = Result<(), Failure>;

pub(crate) static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Lower-case hexadecimal, different on every call in this process and across processes.
pub(crate) fn unique() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    format!(
        "{:x}{:x}{:x}",
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// The migrations of a database, in order, each by its id and its text with
/// Unix line ends, as the runner reads it: every numbered file, as one that
/// 001 began has them, or, for one made new since, the baseline and the files
/// after it (ADR-126). A scratch database is of the first, or, where
/// `NV_TEST_LINEAGE` is `baseline`, of the second.
pub(crate) fn lineage(made_new: bool) -> Result<Vec<(String, String)>, Failure> {
    let read = |directory: &str| -> Result<Vec<(String, String)>, Failure> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if path.extension().is_some_and(|extension| extension == "sql") {
                let id = path.file_stem().ok_or("a migration has a name")?;
                let text = std::fs::read_to_string(&path)?.replace("\r\n", "\n");
                found.push((id.to_string_lossy().into_owned(), text));
            }
        }
        found.sort();
        Ok(found)
    };
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../db/migrations");
    let mut numbered = read(directory)?;
    if made_new {
        let baseline = read(&format!("{directory}/baseline"))?;
        let number = |id: &str| id.split('_').next().map(str::to_owned);
        numbered.retain(|(id, _)| baseline.iter().all(|(base, _)| number(id) > number(base)));
        numbered.splice(0..0, baseline);
    }
    Ok(numbered)
}

pub(crate) const READS: &str = "GRANT SELECT ON nv_account_sessions, nv_identity_principals, nv_account_workspaces, nv_account_workspace_members, nv_schema_migrations TO ";

/// A database of the test's own, and the roles made for it.
pub(crate) struct Scratch {
    pub(crate) service: PgConnectOptions,
    pub(crate) owner: PgConnectOptions,
    pub(crate) database: String,
    pub(crate) roles: Vec<String>,
}

/// The service's own transport settings, for every address made from it:
/// its query as given (`sslmode=verify-full&sslrootcert=...` for a TLS
/// service), or none for a loopback service that names none.
fn transport() -> Result<String, Failure> {
    let address = std::env::var("NV_TEST_DATABASE_URL")?;
    Ok(address.split_once('?').map_or_else(
        || "sslmode=disable".to_owned(),
        |(_, query)| query.to_owned(),
    ))
}

/// The hosts a test service may be on: this machine only (a loopback address,
/// or a socket directory), as `scripts/qualify-candidate-archive.js` holds it.
const LOOPBACK: [&str; 4] = ["localhost", "127.0.0.1", "::1", "[::1]"];

/// The harness creates databases and roles on the service it is given, so it
/// refuses any service not on this machine: a mis-set variable must never
/// reach a real database.
pub(crate) fn on_this_machine(service: &PgConnectOptions) -> Outcome {
    let host = service.get_host();
    if host.starts_with('/') || LOOPBACK.contains(&host) {
        Ok(())
    } else {
        Err(format!("NV_TEST_DATABASE_URL must name a loopback test server, never a real database (host {host})").into())
    }
}

impl Scratch {
    pub(crate) async fn new() -> Result<Self, Failure> {
        Self::before(None).await
    }

    /// The same with the migrations that come before this one alone, for what
    /// that one makes of what it finds.
    pub(crate) async fn before(first_left_out: Option<&str>) -> Result<Self, Failure> {
        let address = std::env::var("NV_TEST_DATABASE_URL").map_err(
            |_| "NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service",
        )?;
        let service = PgConnectOptions::from_str(&address)?;
        on_this_machine(&service)?;
        let database = format!("nv_native_authority_{}", unique());
        let mut connection = PgConnection::connect_with(&service).await?;
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {database}")))
            .execute(&mut connection)
            .await?;
        // Provisioning (ADR-111 §4): no role but those granted it may create
        // temporary tables, which PostgreSQL otherwise grants to PUBLIC.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "REVOKE TEMPORARY ON DATABASE {database} FROM PUBLIC"
        )))
        .execute(&mut connection)
        .await?;
        connection.close().await?;
        let owner = service.clone().database(&database);
        let mut connection = PgConnection::connect_with(&owner).await?;
        let made_new = std::env::var("NV_TEST_LINEAGE").is_ok_and(|lineage| lineage == "baseline");
        // As apps/api/src/platform/persistence/migrations.ts applies them:
        // its bookkeeping table first, then each file in its own transaction.
        sqlx::raw_sql(
            "CREATE TABLE IF NOT EXISTS nv_schema_migrations (
               migration_id text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())",
        )
        .execute(&mut connection)
        .await?;
        let all = lineage(made_new)?.into_iter();
        for (id, migration) in all.take_while(|(id, _)| Some(id.as_str()) != first_left_out) {
            let mut transaction = connection.begin().await?;
            sqlx::raw_sql(AssertSqlSafe(migration.clone()))
                .execute(&mut *transaction)
                .await?;
            sqlx::query(
                "INSERT INTO nv_schema_migrations(migration_id, checksum) VALUES ($1, encode(sha256(convert_to($2, 'UTF8')), 'hex'))",
            )
            .bind(id)
            .bind(migration)
            .execute(&mut *transaction)
            .await?;
            transaction.commit().await?;
        }
        connection.close().await?;
        Ok(Self {
            service,
            owner,
            database,
            roles: Vec::new(),
        })
    }

    /// The owner's connection to the scratch database: it writes the fixtures.
    pub(crate) async fn owner(&self) -> Result<PgConnection, Failure> {
        Ok(PgConnection::connect_with(&self.owner).await?)
    }

    /// A login role granted exactly `grants` (each completed with the role's
    /// name), and the address the store reaches the scratch database by as it.
    pub(crate) async fn role(&mut self, grants: &[&str]) -> Result<String, Failure> {
        let name = format!("nv_native_reader_{}", unique());
        let secret = unique();
        let mut connection = self.owner().await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE ROLE {name} LOGIN PASSWORD '{secret}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
        )))
        .execute(&mut connection)
        .await?;
        self.roles.push(name.clone());
        for grant in grants {
            sqlx::raw_sql(AssertSqlSafe(format!("{grant}{name}")))
                .execute(&mut connection)
                .await?;
        }
        connection.close().await?;
        Ok(format!(
            "postgresql://{name}:{secret}@{}:{}/{}?{}",
            self.service.get_host(),
            self.service.get_port(),
            self.database,
            transport()?
        ))
    }

    /// The least-privileged reader.
    pub(crate) async fn reader(&mut self) -> Result<String, Failure> {
        self.role(&[READS]).await
    }

    /// The service's own address for the scratch database: its owner, a superuser.
    pub(crate) fn owner_address(&self) -> Result<String, Failure> {
        let address = std::env::var("NV_TEST_DATABASE_URL")?;
        let (address, _) = address.split_once('?').unwrap_or((&address, ""));
        let (base, _) = address
            .rsplit_once('/')
            .ok_or("an address names a database")?;
        Ok(format!("{base}/{}?{}", self.database, transport()?))
    }

    pub(crate) async fn drop(self) -> Outcome {
        let mut connection = PgConnection::connect_with(&self.service).await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.database
        )))
        .execute(&mut connection)
        .await?;
        for role in &self.roles {
            sqlx::raw_sql(AssertSqlSafe(format!("DROP ROLE IF EXISTS {role}")))
                .execute(&mut connection)
                .await?;
        }
        connection.close().await?;
        Ok(())
    }
}

/// A principal, its personal workspace and its membership.
#[derive(Debug, Clone)]
pub(crate) struct Account {
    pub(crate) principal: String,
    pub(crate) workspace: String,
}

pub(crate) async fn account(connection: &mut PgConnection) -> Result<Account, Failure> {
    let row = sqlx::query(
        "WITH p AS (INSERT INTO nv_identity_principals(principal_id) VALUES (gen_random_uuid()) RETURNING principal_id),
              w AS (INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id)
                    SELECT gen_random_uuid(), 'personal', principal_id FROM p RETURNING workspace_id, owner_principal_id)
         INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role)
         SELECT workspace_id, owner_principal_id, 'owner' FROM w
         RETURNING principal_id::text AS principal, workspace_id::text AS workspace",
    )
    .fetch_one(&mut *connection)
    .await?;
    Ok(Account {
        principal: row.try_get("principal")?,
        workspace: row.try_get("workspace")?,
    })
}

/// The role an address from [`Scratch::role`] connects as.
pub(crate) fn role_name(address: &str) -> Result<String, Failure> {
    address
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once(':'))
        .map(|(name, _)| name.to_owned())
        .ok_or_else(|| "a role address names its role".into())
}

/// A session value in the server's shape, naming `lineage` when given.
pub(crate) fn value_of(lineage: Option<&str>) -> String {
    let random: String = format!("{:A>43}", unique()).chars().take(43).collect();
    lineage.map_or_else(|| random.clone(), |lineage| format!("{lineage}.{random}"))
}

pub(crate) fn new_lineage() -> String {
    format!("{:0>64}", unique()).chars().take(64).collect()
}

pub(crate) fn digest(value: &str) -> Result<String, Failure> {
    SessionValue::parse(value)
        .map(|value| value.digest())
        .ok_or_else(|| "a fixture value is in the server's shape".into())
}

/// A session of `account` under `value`, of `lineage`, confirmed until
/// `verified` from now (`None`: replaced) and ending `expires` from now.
pub(crate) async fn session(
    connection: &mut PgConnection,
    account: &Account,
    value: &str,
    lineage: &str,
    verified: Option<&str>,
    expires: &str,
) -> Outcome {
    sqlx::query(
        "INSERT INTO nv_account_sessions(session_hash, lineage, principal_id, session_epoch, workspace_id, provider, authority,
                                         provider_session, created_at, verified_until, expires_at)
         SELECT $1, $2, $3::uuid, p.session_epoch, $4::uuid, 'github', 'github.com', $5,
                now() - interval '1 hour', COALESCE(now() + $6::interval, '-infinity'::timestamptz), now() + $7::interval
           FROM nv_identity_principals p WHERE p.principal_id = $3::uuid",
    )
    .bind(digest(value)?)
    .bind(lineage)
    .bind(&account.principal)
    .bind(&account.workspace)
    .bind(unique())
    .bind(verified)
    .bind(expires)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

/// Bounds long enough that a test's own pause never ends a transaction; the
/// production bounds are held to in `scan_races.rs`
/// (`a_wait_past_the_bound_fails_closed_and_is_retried`).
pub(crate) const PATIENT: Limits = Limits {
    max_connections: 8,
    acquire: Duration::from_secs(5),
    statement: Duration::from_secs(15),
    read: Duration::from_secs(30),
};

/// Whether some session of the scratch database waits on a lock now (a row
/// or an advisory lock), asked of the database for up to five seconds.
pub(crate) async fn someone_waits(scratch: &Scratch) -> Result<bool, Failure> {
    at_least_waiting(scratch, 1).await
}

/// Whether `count` sessions of the scratch database wait on a lock at once,
/// asked of the database for up to five seconds.
pub(crate) async fn at_least_waiting(scratch: &Scratch, count: i64) -> Result<bool, Failure> {
    let mut owner = scratch.owner().await?;
    for _ in 0..50 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&mut owner)
        .await?;
        if waiting >= count {
            owner.close().await?;
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    owner.close().await?;
    Ok(false)
}

/// The least the asset store's role holds (`ASSET_WRITER`).
pub(crate) const ASSET_WRITES: [&str; 5] = [
    "GRANT SELECT, INSERT, DELETE ON nv_code_scan_manifests, nv_advisory_packages, nv_advisory_coverage, nv_advisory_lacks, nv_advisory_feed_history, nv_provenance_signers TO ",
    "GRANT SELECT ON nv_identity_principals, nv_account_workspaces, nv_account_workspace_members, nv_asset_site_suspensions, nv_schema_migrations TO ",
    "GRANT SELECT, INSERT, UPDATE ON nv_asset_issuers, nv_asset_connections, nv_asset_repositories, nv_asset_grants, nv_asset_watches, nv_code_scans, nv_code_scan_lookups, nv_asset_site_policies, nv_advisory_feed, nv_advisory_snapshots, nv_asset_advisory_judgements, nv_asset_advisories, nv_workspace_advisories, nv_assurance_standings, nv_assurance_reviews, nv_assurance_rules, nv_assurance_signature_standings, nv_provenance_trust TO ",
    "GRANT SELECT, INSERT ON nv_asset_proofs, nv_asset_webhook_deliveries, nv_asset_audit, nv_code_scan_findings, nv_code_finding_decisions, nv_code_scan_inventories, nv_code_scan_components, nv_asset_dependency_consents, nv_code_scan_finding_advisories, nv_assurance_records, nv_assurance_components, nv_assurance_claims, nv_assurance_needs, nv_assurance_changes, nv_assurance_revocations, nv_advisory_list_names, nv_workspace_advisory_texts, nv_assurance_doubts, nv_assurance_signatures TO ",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON nv_asset_connect_states, nv_asset_events, nv_code_scan_files, nv_dependency_lookup_cache, nv_asset_sites, nv_asset_site_challenges, nv_asset_site_observations, nv_advisories, nv_advisory_lists TO ",
];
