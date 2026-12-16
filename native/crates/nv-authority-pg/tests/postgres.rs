//! The store against a real PostgreSQL: a database of each test's own on the
//! service `NV_TEST_DATABASE_URL` names, built from `db/migrations`, read
//! through a role that may only read what the authority reads. Every row is
//! synthetic. The database and the roles are dropped when the test ends.

use std::error::Error;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nv_authority::session::{ReverifyReason, SessionValue, SignedOutReason};
use nv_authority::workspace::{Recheck, Revoked, WorkspaceDecision, recheck};
use nv_authority_pg::{APPLICATION_NAME, AuthorityStore, Limits, RoleProblem, StoreError};
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{AssertSqlSafe, Connection, Row};

type Failure = Box<dyn Error + Send + Sync>;
type Outcome = Result<(), Failure>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Lower-case hexadecimal, different on every call in this process and across processes.
fn unique() -> String {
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

/// A session value in the server's shape, naming `lineage` when given.
fn value_of(lineage: Option<&str>) -> String {
    let random: String = format!("{:A>43}", unique()).chars().take(43).collect();
    lineage.map_or_else(|| random.clone(), |lineage| format!("{lineage}.{random}"))
}

fn new_lineage() -> String {
    format!("{:0>64}", unique()).chars().take(64).collect()
}

fn digest(value: &str) -> Result<String, Failure> {
    SessionValue::parse(value)
        .map(|value| value.digest())
        .ok_or_else(|| "a fixture value is in the server's shape".into())
}

const READS: &str = "GRANT SELECT ON nv_account_sessions, nv_identity_principals, nv_account_workspaces, nv_account_workspace_members TO ";

/// A database of the test's own, and the roles made for it.
struct Scratch {
    service: PgConnectOptions,
    owner: PgConnectOptions,
    database: String,
    roles: Vec<String>,
}

impl Scratch {
    async fn new() -> Result<Self, Failure> {
        let address = std::env::var("NV_TEST_DATABASE_URL").map_err(
            |_| "NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service",
        )?;
        let service = PgConnectOptions::from_str(&address)?;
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
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../db/migrations");
        let mut files: Vec<_> = std::fs::read_dir(directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "sql"))
            .collect();
        files.sort();
        // As apps/api/src/platform/persistence/migrations.ts applies them:
        // its bookkeeping table first, then each file in its own transaction.
        sqlx::raw_sql(
            "CREATE TABLE IF NOT EXISTS nv_schema_migrations (
               migration_id text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())",
        )
        .execute(&mut connection)
        .await?;
        for file in files {
            let migration = std::fs::read_to_string(&file)?;
            let id = file
                .file_stem()
                .map_or_default(|stem| stem.to_string_lossy().into_owned());
            let mut transaction = connection.begin().await?;
            sqlx::raw_sql(AssertSqlSafe(migration))
                .execute(&mut *transaction)
                .await?;
            sqlx::query(
                "INSERT INTO nv_schema_migrations(migration_id, checksum) VALUES ($1, 'fixture')",
            )
            .bind(id)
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
    async fn owner(&self) -> Result<PgConnection, Failure> {
        Ok(PgConnection::connect_with(&self.owner).await?)
    }

    /// A login role granted exactly `grants` (each completed with the role's
    /// name), and the address the store reaches the scratch database by as it.
    async fn role(&mut self, grants: &[&str]) -> Result<String, Failure> {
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
            "postgresql://{name}:{secret}@{}:{}/{}?sslmode=disable",
            self.service.get_host(),
            self.service.get_port(),
            self.database
        ))
    }

    /// The least-privileged reader.
    async fn reader(&mut self) -> Result<String, Failure> {
        self.role(&[READS]).await
    }

    /// The service's own address for the scratch database: its owner, a superuser.
    fn owner_address(&self) -> Result<String, Failure> {
        let address = std::env::var("NV_TEST_DATABASE_URL")?;
        let (base, _) = address
            .rsplit_once('/')
            .ok_or("an address names a database")?;
        Ok(format!("{base}/{}?sslmode=disable", self.database))
    }

    async fn drop(self) -> Outcome {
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
struct Account {
    principal: String,
    workspace: String,
}

async fn account(connection: &mut PgConnection) -> Result<Account, Failure> {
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

/// A session of `account` under `value`, of `lineage`, confirmed until
/// `verified` from now (`None`: replaced) and ending `expires` from now.
async fn session(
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

/// The role an address from [`Scratch::role`] connects as.
fn role_name(address: &str) -> Result<String, Failure> {
    address
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once(':'))
        .map(|(name, _)| name.to_owned())
        .ok_or_else(|| "a role address names its role".into())
}

fn store(address: &str, limits: Limits) -> Result<AuthorityStore, Failure> {
    AuthorityStore::connect_lazy(address, limits).map_err(|error| format!("{error:?}").into())
}

async fn decide(store: &AuthorityStore, value: &str) -> Result<WorkspaceDecision, Failure> {
    store
        .decide(Some(value))
        .await
        .map_err(|error| format!("{error:?}").into())
}

/// Backends of the store in the scratch database that are not idle.
async fn busy_backends(scratch: &Scratch) -> Result<i64, Failure> {
    let mut connection = scratch.owner().await?;
    let count = sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND application_name = $2 AND state <> 'idle'",
    )
    .bind(&scratch.database)
    .bind(APPLICATION_NAME)
    .fetch_one(&mut connection)
    .await?;
    connection.close().await?;
    Ok(count)
}

/// Waits, up to five seconds, for every backend of the store to be idle or gone.
async fn settled(scratch: &Scratch) -> Result<bool, Failure> {
    for _ in 0..50 {
        if busy_backends(scratch).await? == 0 {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(false)
}

/// An owner's transaction holding every reader of the session table off.
async fn lock_sessions(scratch: &Scratch) -> Result<PgConnection, Failure> {
    let mut connection = scratch.owner().await?;
    sqlx::raw_sql("BEGIN; LOCK TABLE nv_account_sessions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut connection)
        .await?;
    Ok(connection)
}

async fn release(mut connection: PgConnection) -> Outcome {
    sqlx::raw_sql("ROLLBACK").execute(&mut connection).await?;
    connection.close().await?;
    Ok(())
}

fn admitted_to(decision: &WorkspaceDecision, account: &Account) -> bool {
    matches!(decision, WorkspaceDecision::Admitted(grant)
        if grant.stamp.principal_id == account.principal && grant.stamp.workspace_id == account.workspace)
}

/// The session's instants and the workspace's creation as the TypeScript
/// server writes them (`toISOString` of what node-pg reads), from the database.
async fn reference_texts(owner: &mut PgConnection, value: &str) -> Result<[String; 3], Failure> {
    let row = sqlx::query(
        "SELECT to_char(s.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS expires,
                to_char(s.verified_until AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS verified,
                to_char(w.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS created
           FROM nv_account_sessions s JOIN nv_account_workspaces w USING (workspace_id) WHERE s.session_hash = $1",
    )
    .bind(digest(value)?)
    .fetch_one(&mut *owner)
    .await?;
    Ok([
        row.try_get("expires")?,
        row.try_get("verified")?,
        row.try_get("created")?,
    ])
}

fn grant_texts(grant: &nv_authority::workspace::WorkspaceGrant) -> [String; 3] {
    [
        grant.expires_at_text.clone(),
        grant.verified_until_text.clone(),
        grant.created_at_text.clone(),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decisions_follow_the_reference_on_a_real_database() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    let mut owner = scratch.owner().await?;
    let someone = account(&mut owner).await?;

    let live = value_of(Some(&new_lineage()));
    session(
        &mut owner,
        &someone,
        &live,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    let unconfirmed = value_of(None);
    session(
        &mut owner,
        &someone,
        &unconfirmed,
        &new_lineage(),
        Some("-1 minute"),
        "12 hours",
    )
    .await?;
    let ended = value_of(None);
    session(
        &mut owner,
        &someone,
        &ended,
        &new_lineage(),
        Some("-2 minutes"),
        "-1 minute",
    )
    .await?;
    let lineage = new_lineage();
    let replaced = value_of(Some(&lineage));
    session(&mut owner, &someone, &replaced, &lineage, None, "12 hours").await?;
    session(
        &mut owner,
        &someone,
        &value_of(Some(&lineage)),
        &lineage,
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    let orphan_lineage = new_lineage();
    let orphaned = value_of(Some(&orphan_lineage));
    session(
        &mut owner,
        &someone,
        &orphaned,
        &orphan_lineage,
        None,
        "12 hours",
    )
    .await?;

    let store = store(&reader, Limits::DEFAULT)?;
    let decided = decide(&store, &live).await?;
    let WorkspaceDecision::Admitted(grant) = &decided else {
        return Err(format!("a live session admits: {decided:?}").into());
    };
    assert_eq!(grant.stamp.principal_id, someone.principal);
    assert_eq!(grant.stamp.workspace_id, someone.workspace);
    assert_eq!(
        (grant.kind.as_str(), grant.stamp.role.as_str()),
        ("personal", "owner")
    );
    assert_eq!(
        reference_texts(&mut owner, &live).await?,
        grant_texts(grant)
    );
    assert_eq!(
        grant.expires_at_text.len(),
        "2026-12-15T10:00:00.000Z".len()
    );

    assert_eq!(
        decide(&store, &unconfirmed).await?,
        WorkspaceDecision::Reverify(ReverifyReason::Unverified)
    );
    assert_eq!(
        decide(&store, &replaced).await?,
        WorkspaceDecision::Reverify(ReverifyReason::Superseded)
    );
    for refused in [
        ended.as_str(),
        orphaned.as_str(),
        &value_of(None),
        &value_of(Some(&new_lineage())),
    ] {
        assert_eq!(
            decide(&store, refused).await?,
            WorkspaceDecision::SignedOut(SignedOutReason::NoLiveSession)
        );
    }
    owner.close().await?;
    scratch.drop().await
}

/// No value, or one not in the server's shape, is refused before any read:
/// the store here could not reach a database if it tried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_or_malformed_value_is_refused_without_a_read() -> Outcome {
    let store = store(
        "postgresql://nobody@127.0.0.1:1/nowhere?sslmode=disable",
        Limits::DEFAULT,
    )?;
    assert_eq!(
        store.decide(None).await,
        Ok(WorkspaceDecision::SignedOut(SignedOutReason::NoValue))
    );
    let live = value_of(Some(&new_lineage()));
    for malformed in [
        "",
        "x",
        "' OR 1=1 --",
        &format!("{live} "),
        &live.to_uppercase(),
        &format!("{live}{live}"),
    ] {
        assert_eq!(
            store.decide(Some(malformed)).await,
            Ok(WorkspaceDecision::SignedOut(SignedOutReason::Malformed))
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_principal_never_reads_anothers_workspace() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    let mut owner = scratch.owner().await?;
    let first = account(&mut owner).await?;
    let second = account(&mut owner).await?;
    let first_value = value_of(Some(&new_lineage()));
    let second_value = value_of(Some(&new_lineage()));
    session(
        &mut owner,
        &first,
        &first_value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    session(
        &mut owner,
        &second,
        &second_value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    // A session's own row names its workspace, and only its principal's: the
    // database refuses a session of one principal in another's workspace.
    let crossed = session(
        &mut owner,
        &Account {
            principal: first.principal.clone(),
            workspace: second.workspace.clone(),
        },
        &value_of(None),
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await;
    assert!(crossed.is_err());

    let store = store(&reader, Limits::DEFAULT)?;
    assert!(admitted_to(&decide(&store, &first_value).await?, &first));
    assert!(admitted_to(&decide(&store, &second_value).await?, &second));

    // Row security holds for the reader on its own, as a second wall.
    let mut as_reader = PgConnection::connect(&reader).await?;
    let mut visible = Vec::new();
    for (principal, workspace) in [
        (first.principal.as_str(), &first.workspace),
        (first.principal.as_str(), &second.workspace),
        ("", &first.workspace),
    ] {
        sqlx::query("SELECT set_config('nv.request_principal', $1, false)")
            .bind(principal)
            .execute(&mut as_reader)
            .await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM nv_account_workspaces WHERE workspace_id = $1::uuid)
                  + (SELECT count(*) FROM nv_account_workspace_members WHERE workspace_id = $1::uuid)",
        )
        .bind(workspace)
        .fetch_one(&mut as_reader)
        .await?;
        visible.push(count);
    }
    assert_eq!(visible, [2, 0, 0]);
    // And the reader changes nothing.
    let write =
        sqlx::query("UPDATE nv_account_sessions SET last_seen_at = now() WHERE session_hash = $1")
            .bind(digest(&first_value)?)
            .execute(&mut as_reader)
            .await;
    assert!(write.is_err());
    as_reader.close().await?;
    owner.close().await?;
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_is_seen_by_the_next_read_and_a_recheck_refuses() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    let mut owner = scratch.owner().await?;
    let suspended = account(&mut owner).await?;
    let signed_out = account(&mut owner).await?;
    let suspended_value = value_of(Some(&new_lineage()));
    let signed_out_value = value_of(Some(&new_lineage()));
    session(
        &mut owner,
        &suspended,
        &suspended_value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    session(
        &mut owner,
        &signed_out,
        &signed_out_value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    let store = store(&reader, Limits::DEFAULT)?;

    let WorkspaceDecision::Admitted(first) = decide(&store, &suspended_value).await? else {
        return Err("the session admits before its principal is suspended".into());
    };
    let WorkspaceDecision::Admitted(second) = decide(&store, &signed_out_value).await? else {
        return Err("the session admits before its principal signs out everywhere".into());
    };

    // Reads racing the suspension each see one whole state: admitted, or signed out.
    let racing: Vec<_> = (0..32)
        .map(|_| {
            let store = store.clone();
            let value = suspended_value.clone();
            tokio::spawn(async move { store.decide(Some(&value)).await })
        })
        .collect();
    sqlx::query("UPDATE nv_identity_principals SET status = 'suspended', status_changed_at = now() WHERE principal_id = $1::uuid")
        .bind(&suspended.principal)
        .execute(&mut owner)
        .await?;
    for read in racing {
        let decided = read.await?.map_err(|error| format!("{error:?}"))?;
        assert!(
            admitted_to(&decided, &suspended)
                || decided == WorkspaceDecision::SignedOut(SignedOutReason::NoLiveSession),
            "{decided:?}"
        );
    }
    sqlx::query("UPDATE nv_identity_principals SET session_epoch = session_epoch + 1 WHERE principal_id = $1::uuid")
        .bind(&signed_out.principal)
        .execute(&mut owner)
        .await?;

    for (grant, value) in [(first, &suspended_value), (second, &signed_out_value)] {
        let fresh = decide(&store, value).await?;
        assert_eq!(
            fresh,
            WorkspaceDecision::SignedOut(SignedOutReason::NoLiveSession)
        );
        assert_eq!(
            recheck(&grant.stamp, &fresh),
            Recheck::Revoked(Revoked::SessionEnded)
        );
    }
    owner.close().await?;
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_role_is_held_to_reading() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    assert_eq!(store(&reader, Limits::DEFAULT)?.verify_role().await, Ok(()));

    let writer = scratch
        .role(&[READS, "GRANT INSERT ON nv_account_sessions TO "])
        .await?;
    assert_eq!(
        store(&writer, Limits::DEFAULT)?.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::MayWrite(
            "nv_account_sessions"
        )]))
    );
    let partial = scratch
        .role(&["GRANT SELECT ON nv_account_sessions, nv_identity_principals, nv_account_workspaces TO "])
        .await?;
    assert_eq!(
        store(&partial, Limits::DEFAULT)?.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::CannotRead(
            "nv_account_workspace_members"
        )]))
    );
    let creator = scratch
        .role(&[READS, "GRANT CREATE ON SCHEMA public TO "])
        .await?;
    assert_eq!(
        store(&creator, Limits::DEFAULT)?.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::CreatesInSchema]))
    );
    // A column grant writes as surely as a table grant.
    let column_writer = scratch
        .role(&[
            READS,
            "GRANT INSERT (session_hash) ON nv_account_sessions TO ",
        ])
        .await?;
    assert_eq!(
        store(&column_writer, Limits::DEFAULT)?.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::MayWrite(
            "nv_account_sessions"
        )]))
    );
    // A role the reader can become is held too: here one that passes row security.
    let lever = format!("nv_native_lever_{}", unique());
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "CREATE ROLE {lever} NOLOGIN BYPASSRLS"
    )))
    .execute(&mut owner)
    .await?;
    owner.close().await?;
    scratch.roles.push(lever.clone());
    let grant = format!("GRANT {lever} TO ");
    let member = scratch.role(&[READS, &grant]).await?;
    assert_eq!(
        store(&member, Limits::DEFAULT)?.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::MemberOfRole]))
    );

    let Err(StoreError::Role(problems)) = store(&scratch.owner_address()?, Limits::DEFAULT)?
        .verify_role()
        .await
    else {
        return Err("the service's owner is refused".into());
    };
    for problem in [
        RoleProblem::Superuser,
        RoleProblem::BypassesRowSecurity,
        RoleProblem::Owns("nv_account_sessions"),
        RoleProblem::Owns("nv_account_workspace_members"),
    ] {
        assert!(problems.contains(&problem), "{problems:?}");
    }

    let mut owner = scratch.owner().await?;
    sqlx::raw_sql("ALTER TABLE nv_account_workspace_members DISABLE ROW LEVEL SECURITY")
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    assert_eq!(
        store(&reader, Limits::DEFAULT)?.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::RowSecurityOff(
            "nv_account_workspace_members"
        )]))
    );
    scratch.drop().await
}

/// The reader holds nothing in the database beyond reading its four tables.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_role_reaches_nothing_beyond_its_tables() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql(
        "CREATE SCHEMA nv_probe; CREATE TABLE nv_probe.other (id int); CREATE SEQUENCE nv_probe_sequence",
    )
    .execute(&mut owner)
    .await?;
    owner.close().await?;
    let reader = scratch.reader().await?;
    assert_eq!(store(&reader, Limits::DEFAULT)?.verify_role().await, Ok(()));

    let create_on_database = format!("GRANT CREATE ON DATABASE {} TO ", scratch.database);
    let cases: [(Vec<&str>, Vec<RoleProblem>); 6] = [
        (
            vec!["GRANT SELECT ON nv_schema_migrations TO "],
            vec![RoleProblem::ReachesOtherRelations(1)],
        ),
        (
            vec![
                "GRANT USAGE ON SCHEMA nv_probe TO ",
                "GRANT SELECT ON nv_probe.other TO ",
            ],
            vec![RoleProblem::ReachesOtherRelations(1)],
        ),
        (
            vec!["GRANT UPDATE (id) ON nv_probe.other TO "],
            vec![RoleProblem::ReachesOtherRelations(1)],
        ),
        (
            vec!["GRANT USAGE ON SEQUENCE nv_probe_sequence TO "],
            vec![RoleProblem::ReachesOtherRelations(1)],
        ),
        (
            vec!["GRANT CREATE ON SCHEMA nv_probe TO "],
            vec![RoleProblem::CreatesInSchema],
        ),
        (
            vec![create_on_database.as_str()],
            vec![RoleProblem::CreatesSchemas],
        ),
    ];
    for (grants, expected) in cases {
        let address = scratch.role(&[&[READS][..], &grants[..]].concat()).await?;
        assert_eq!(
            store(&address, Limits::DEFAULT)?.verify_role().await,
            Err(StoreError::Role(expected)),
            "{grants:?}"
        );
    }

    let owning = scratch
        .role(&[READS, "ALTER SEQUENCE nv_probe_sequence OWNER TO "])
        .await?;
    let Err(StoreError::Role(problems)) = store(&owning, Limits::DEFAULT)?.verify_role().await
    else {
        return Err("a role that owns an object is refused".into());
    };
    assert!(problems.contains(&RoleProblem::OwnsObjects), "{problems:?}");

    // A definer function anyone may call runs with its owner's rights: the reader could reach through it.
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql("CREATE FUNCTION nv_probe_definer() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'")
        .execute(&mut owner)
        .await?;
    assert_eq!(
        store(&reader, Limits::DEFAULT)?.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::CallsDefinerFunctions]))
    );
    sqlx::raw_sql("REVOKE EXECUTE ON FUNCTION nv_probe_definer() FROM PUBLIC")
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    assert_eq!(store(&reader, Limits::DEFAULT)?.verify_role().await, Ok(()));
    scratch.drop().await
}

/// Temporary tables, `MAINTAIN` (PostgreSQL 17) and large objects.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_role_creates_nothing_and_maintains_nothing() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql(
        "CREATE SCHEMA nv_probe; CREATE TABLE nv_probe.other (id int);
         CREATE TABLE nv_probe.nv_account_sessions (LIKE public.nv_account_sessions)",
    )
    .execute(&mut owner)
    .await?;
    let seventeen =
        sqlx::query_scalar::<_, i32>("SELECT current_setting('server_version_num')::int")
            .fetch_one(&mut owner)
            .await?
            >= 170_000;
    owner.close().await?;

    let temporary = format!("GRANT TEMPORARY ON DATABASE {} TO ", scratch.database);
    let address = scratch.role(&[READS, &temporary]).await?;
    assert_eq!(
        store(&address, Limits::DEFAULT)?.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::CreatesTemporaryTables]))
    );

    if seventeen {
        let address = scratch
            .role(&[
                READS,
                "GRANT USAGE ON SCHEMA nv_probe TO ",
                "GRANT MAINTAIN ON nv_probe.other TO ",
            ])
            .await?;
        assert_eq!(
            store(&address, Limits::DEFAULT)?.verify_role().await,
            Err(StoreError::Role(vec![RoleProblem::ReachesOtherRelations(
                1
            )]))
        );
        let address = scratch
            .role(&[READS, "GRANT MAINTAIN ON nv_account_sessions TO "])
            .await?;
        assert_eq!(
            store(&address, Limits::DEFAULT)?.verify_role().await,
            Err(StoreError::Role(vec![RoleProblem::MayWrite(
                "nv_account_sessions"
            )]))
        );
    }

    // A large object is an object the role owns.
    let address = scratch.reader().await?;
    let mut owner = scratch.owner().await?;
    let object: i64 = sqlx::query_scalar("SELECT lo_create(0)::int8")
        .fetch_one(&mut owner)
        .await?;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER LARGE OBJECT {object} OWNER TO {}",
        role_name(&address)?
    )))
    .execute(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(
        store(&address, Limits::DEFAULT)?.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::OwnsObjects]))
    );

    scratch.drop().await
}

/// A search path the role sets does not move the store, and a grant given
/// after the store verified refuses the next connection the pool opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_store_is_pinned_and_rechecks_each_connection() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql(
        "CREATE SCHEMA nv_probe; CREATE TABLE nv_probe.nv_account_sessions (LIKE public.nv_account_sessions)",
    )
    .execute(&mut owner)
    .await?;
    owner.close().await?;

    // A search path the role sets for itself does not move the store: the
    // lookalike table in nv_probe is never read.
    let reader = scratch
        .role(&[
            READS,
            "GRANT USAGE ON SCHEMA nv_probe TO ",
            "GRANT SELECT ON nv_probe.nv_account_sessions TO ",
        ])
        .await?;
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER ROLE {} SET search_path = nv_probe, public",
        role_name(&reader)?
    )))
    .execute(&mut owner)
    .await?;
    let account = account(&mut owner).await?;
    let value = value_of(None);
    session(
        &mut owner,
        &account,
        &value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    owner.close().await?;
    let pinned = store(&reader, Limits::DEFAULT)?;
    // Pinned to public, the lookalike is another relation it reaches, and the
    // read still meets the real table.
    assert_eq!(
        pinned.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::ReachesOtherRelations(
            1
        )]))
    );
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "REVOKE SELECT ON nv_probe.nv_account_sessions FROM {}",
        role_name(&reader)?
    )))
    .execute(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(pinned.verify_role().await, Ok(()));
    assert!(admitted_to(&decide(&pinned, &value).await?, &account));
    // A schema the role cannot use, or that is missing, is not pinned.
    let elsewhere = AuthorityStore::connect_lazy_in(&reader, "nv_missing", Limits::DEFAULT)
        .map_err(|error| format!("{error:?}"))?;
    let Err(StoreError::Role(problems)) = elsewhere.verify_role().await else {
        return Err("a store pinned to a missing schema is refused".into());
    };
    assert!(
        problems.contains(&RoleProblem::SchemaNotPinned),
        "{problems:?}"
    );
    assert!(AuthorityStore::connect_lazy_in(&reader, "a,public", Limits::DEFAULT).is_err());

    // A grant given after the store verified refuses the next connection the
    // pool opens: the read does not serve on it.
    let late = scratch.reader().await?;
    let late_name = role_name(&late)?;
    let drifting = store(
        &late,
        Limits {
            acquire: Duration::from_millis(600),
            ..Limits::DEFAULT
        },
    )?;
    assert_eq!(drifting.verify_role().await, Ok(()));
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "GRANT INSERT ON nv_account_sessions TO {late_name}"
    )))
    .execute(&mut owner)
    .await?;
    owner.close().await?;
    assert!(drifting.decide(Some(&value)).await.is_err());
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "REVOKE INSERT ON nv_account_sessions FROM {late_name}"
    )))
    .execute(&mut owner)
    .await?;
    owner.close().await?;
    assert!(admitted_to(&decide(&drifting, &value).await?, &account));
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_pool_refuses_rather_than_waits() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    let mut owner = scratch.owner().await?;
    let someone = account(&mut owner).await?;
    let value = value_of(Some(&new_lineage()));
    session(
        &mut owner,
        &someone,
        &value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    owner.close().await?;
    let store = store(
        &reader,
        Limits {
            max_connections: 1,
            acquire: Duration::from_millis(200),
            statement: Duration::from_secs(5),
            read: Duration::from_secs(8),
        },
    )?;

    let lock = lock_sessions(&scratch).await?;
    let holding = {
        let store = store.clone();
        let value = value.clone();
        tokio::spawn(async move { store.decide(Some(&value)).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(store.decide(Some(&value)).await, Err(StoreError::Exhausted));
    release(lock).await?;
    let held = holding.await?.map_err(|error| format!("{error:?}"))?;
    assert!(admitted_to(&held, &someone));
    assert!(admitted_to(&decide(&store, &value).await?, &someone));
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_statement_past_its_bound_refuses_and_the_pool_recovers() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    let mut owner = scratch.owner().await?;
    let someone = account(&mut owner).await?;
    let value = value_of(Some(&new_lineage()));
    session(
        &mut owner,
        &someone,
        &value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    owner.close().await?;
    let store = store(
        &reader,
        Limits {
            max_connections: 1,
            acquire: Duration::from_secs(2),
            statement: Duration::from_millis(300),
            read: Duration::from_secs(5),
        },
    )?;

    let lock = lock_sessions(&scratch).await?;
    assert_eq!(store.decide(Some(&value)).await, Err(StoreError::TimedOut));
    release(lock).await?;
    assert!(settled(&scratch).await?);
    assert!(admitted_to(&decide(&store, &value).await?, &someone));
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_read_closes_its_connection() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    let mut owner = scratch.owner().await?;
    let someone = account(&mut owner).await?;
    let value = value_of(Some(&new_lineage()));
    session(
        &mut owner,
        &someone,
        &value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    owner.close().await?;
    let store = store(
        &reader,
        Limits {
            max_connections: 1,
            acquire: Duration::from_secs(2),
            statement: Duration::from_secs(10),
            read: Duration::from_millis(300),
        },
    )?;

    // The read is dropped mid-transaction, inside its snapshot.
    let lock = lock_sessions(&scratch).await?;
    assert_eq!(store.decide(Some(&value)).await, Err(StoreError::TimedOut));
    // A caller that gives up drops the read the same way.
    let abandoned = {
        let store = store.clone();
        let value = value.clone();
        tokio::spawn(async move { store.decide(Some(&value)).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    abandoned.abort();
    release(lock).await?;
    // Neither connection came back to the pool part-way through a transaction.
    assert!(settled(&scratch).await?);
    assert!(admitted_to(&decide(&store, &value).await?, &someone));
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_committed_read_leaves_its_connection_clean() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let reader = scratch.reader().await?;
    let mut owner = scratch.owner().await?;
    let first = account(&mut owner).await?;
    let second = account(&mut owner).await?;
    let first_value = value_of(Some(&new_lineage()));
    let second_value = value_of(Some(&new_lineage()));
    session(
        &mut owner,
        &first,
        &first_value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    session(
        &mut owner,
        &second,
        &second_value,
        &new_lineage(),
        Some("10 minutes"),
        "12 hours",
    )
    .await?;
    owner.close().await?;
    // One connection serves both principals in turn.
    let store = store(
        &reader,
        Limits {
            max_connections: 1,
            ..Limits::DEFAULT
        },
    )?;
    for _ in 0..3 {
        assert!(admitted_to(&decide(&store, &first_value).await?, &first));
        assert!(admitted_to(&decide(&store, &second_value).await?, &second));
    }
    assert_eq!(busy_backends(&scratch).await?, 0);
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_database_or_a_bad_address_refuses() -> Outcome {
    let unreachable = AuthorityStore::connect_lazy(
        "postgresql://nobody@127.0.0.1:1/nowhere?sslmode=disable",
        Limits {
            acquire: Duration::from_millis(300),
            ..Limits::DEFAULT
        },
    )
    .map_err(|error| format!("{error:?}"))?;
    let decided = unreachable.decide(Some(&value_of(None))).await;
    assert!(
        matches!(
            decided,
            Err(StoreError::Unavailable | StoreError::Exhausted)
        ),
        "{decided:?}"
    );
    assert!(unreachable.verify_role().await.is_err());
    assert_eq!(
        AuthorityStore::connect_lazy("not an address", Limits::DEFAULT).map(|_| ()),
        Err(StoreError::Configuration)
    );
    assert_eq!(
        AuthorityStore::connect_lazy(
            "postgresql://nobody@127.0.0.1:1/nowhere",
            Limits {
                read: Duration::ZERO,
                ..Limits::DEFAULT
            }
        )
        .map(|_| ()),
        Err(StoreError::Configuration)
    );
    Ok(())
}
