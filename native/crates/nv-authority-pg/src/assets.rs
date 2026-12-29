//! The asset store (NX-4, ADR-112): the only writer of the 038 tables, under
//! a role of its own ([`ASSET_WRITER`]).
//!
//! Every operation is one transaction, bounded like the authority's reads, on
//! a connection that is closed rather than returned if the transaction does
//! not visibly commit. A principal's operation first sets the request
//! principal and reads, in the same transaction, that the principal is an
//! active owner of the workspace: the session decision that admitted the
//! request is not taken on trust here. A provider event, which acts for no
//! principal, runs in the system scope. Row security on every workspace table
//! is a second wall behind the filters each statement already carries.
//!
//! No provider call happens inside a transaction: the control plane asks the
//! provider first and hands this store what it said.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use nv_authority::connection::{ConnectionState, GrantRow, Revoke, proof_fresh};
use nv_authority::session::Instant;
use nv_authority::site::{self, MAX_DAILY_READS_OF_ALL};
use sqlx::Row;
use sqlx::postgres::{PgConnectOptions, PgPool, PgRow};
use tokio::sync::watch;

use crate::role::{RoleProfile, TableGrant, Write};
use crate::scans::{QueueSeen, standing};
use crate::schema::{self, Gate};
use crate::watch::{end_watches, look_again};
use crate::{Custody, Limits, StoreError, classify, pool, verify};

const READ: &[Write] = &[];
const INSERT: &[Write] = &[Write::Insert];
const INSERT_UPDATE: &[Write] = &[Write::Insert, Write::Update];

/// The asset store's role: it reads who is an owner of which workspace, and
/// keeps the asset tables. Nothing else.
pub const ASSET_WRITER: RoleProfile = RoleProfile {
    tables: &[
        TableGrant {
            table: "nv_identity_principals",
            writes: READ,
            row_security: false,
        },
        TableGrant {
            table: "nv_account_workspaces",
            writes: READ,
            row_security: true,
        },
        TableGrant {
            table: "nv_account_workspace_members",
            writes: READ,
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_issuers",
            writes: INSERT_UPDATE,
            row_security: false,
        },
        TableGrant {
            table: "nv_asset_connections",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_proofs",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_repositories",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_grants",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_connect_states",
            writes: &[Write::Insert, Write::Update, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_webhook_deliveries",
            writes: INSERT,
            row_security: false,
        },
        TableGrant {
            table: "nv_asset_audit",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_code_scans",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_code_scan_findings",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_code_scan_files",
            // DELETE: listings of automatic scans no change is read from (056).
            writes: &[Write::Insert, Write::Update, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_watches",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_events",
            // DELETE: what is past its retention (056).
            writes: &[Write::Insert, Write::Update, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_code_finding_decisions",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_code_scan_inventories",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_code_scan_components",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_dependency_consents",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_dependency_lookup_cache",
            // DELETE: stale answers are evicted as answers are kept (044).
            writes: &[Write::Insert, Write::Update, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_code_scan_lookups",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_code_scan_finding_advisories",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_code_scan_manifests",
            // DELETE: what manifests stated to an attempt that is over (051).
            writes: &[Write::Insert, Write::Delete],
            row_security: true,
        },
        // What was claimed of a repository, on what evidence, and what became
        // of it, which is added to and never rewritten; and whether it stands
        // now, which is (058, assurance.rs).
        TableGrant {
            table: "nv_assurance_records",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_components",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_claims",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_needs",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_changes",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_revocations",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_standings",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_reviews",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_rules",
            writes: INSERT_UPDATE,
            row_security: false,
        },
        // Whose signature a record came with, which is never rewritten; whether
        // that still counts; and whom the operator's file trusts, which is read
        // by the service's own work alone (061, provenance.rs).
        TableGrant {
            table: "nv_assurance_signatures",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_signature_standings",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_provenance_trust",
            writes: INSERT_UPDATE,
            row_security: false,
        },
        TableGrant {
            table: "nv_provenance_signers",
            // DELETE: whom the file as it is now does not name.
            writes: &[Write::Insert, Write::Delete],
            row_security: true,
        },
        // The operator's feed of advisories, which is nobody's in particular,
        // and what it says of each repository (057, advisories.rs). It is made
        // of what every workspace names, so all of it but its state as a whole
        // is read by the service's own work alone (059, 060).
        TableGrant {
            table: "nv_advisory_feed",
            writes: INSERT_UPDATE,
            row_security: false,
        },
        TableGrant {
            table: "nv_advisories",
            // DELETE: what the feed as it is now does not state of a source (060).
            writes: &[Write::Insert, Write::Update, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_advisory_packages",
            // DELETE: what an advisory named before it was changed.
            writes: &[Write::Insert, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_advisory_snapshots",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_advisory_lacks",
            // DELETE: what the archives of the feed before lacked.
            writes: &[Write::Insert, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_advisory_lists",
            // DELETE: a list that no feed was made for in its time.
            writes: &[Write::Insert, Write::Update, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_advisory_list_names",
            writes: INSERT,
            row_security: true,
        },
        // What a workspace was told of an advisory (060, told.rs).
        TableGrant {
            table: "nv_workspace_advisories",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_workspace_advisory_texts",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_assurance_doubts",
            writes: INSERT,
            row_security: true,
        },
        TableGrant {
            table: "nv_advisory_coverage",
            // DELETE: what the feed before covered and this one does not.
            writes: &[Write::Insert, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_advisory_feed_history",
            // DELETE: the oldest states that no judgement was made by.
            writes: &[Write::Insert, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_advisory_judgements",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_advisories",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        // A workspace's sites, their challenges, monitoring policies and
        // observations (048, sites.rs). DELETE: what is past its retention.
        TableGrant {
            table: "nv_asset_sites",
            writes: &[Write::Insert, Write::Update, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_site_challenges",
            writes: &[Write::Insert, Write::Update, Write::Delete],
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_site_policies",
            writes: INSERT_UPDATE,
            row_security: true,
        },
        TableGrant {
            table: "nv_asset_site_observations",
            writes: &[Write::Insert, Write::Update, Write::Delete],
            row_security: true,
        },
        TableGrant {
            // Read only: an operator's stop of site reads (055) is no process's to lift.
            table: "nv_asset_site_suspensions",
            writes: READ,
            row_security: true,
        },
        TableGrant {
            // Read only: the record every write holds the schema to (`schema.rs`).
            table: "nv_schema_migrations",
            writes: READ,
            row_security: false,
        },
    ],
};

/// What a transaction may do, and so what it is held to first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Writes, once the schema is found to be this build's (`schema.rs`): it
    /// holds the migration runner off until it ends.
    Write(Gate),
    /// Reads only, in one snapshot, whatever the schema. A plane whose schema
    /// moved is stopped by its next write or its own watch, not by its reads.
    Read,
}

impl Mode {
    const fn begin(self) -> &'static str {
        match self {
            Self::Write(_) => "BEGIN ISOLATION LEVEL READ COMMITTED",
            Self::Read => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
        }
    }
}

/// Has a read act for a principal, and each of its statements be planned once
/// for a connection. `PostgreSQL` would else plan one again each time where it
/// thinks that worth it, and it goes by how much of a table every workspace
/// has: beside a large one, an answer to a small one took a millisecond longer
/// (ADR-125). What it is planned by is still of the table as a whole, and no
/// more of one question than of another. Planned so it is not known how little
/// one workspace has, and then all of a table, or of an index, may seem as
/// cheap to read as a part of it. So an index is used wherever there is one,
/// and a page of it is priced as on what has no moving parts, and not as on a
/// turning disk: an answer to one workspace then goes through the rows of
/// others only where these are few.
const ACT_FOR_A_READ: &str = "SELECT set_config('nv.request_principal', $1, true), set_config('plan_cache_mode', 'force_generic_plan', true),
        set_config('enable_seqscan', 'off', true), set_config('random_page_cost', '1.1', true)";

/// Has what follows in a read be planned by the values asked for, and each
/// time: where one statement serves any choice of filters, a plan for all of
/// them at once expects next to nothing to be found, and so goes through
/// everything to tell the newest of it.
pub(crate) const PLANNED_BY_VALUES: &str = "SET LOCAL plan_cache_mode = force_custom_plan";

/// Who a transaction acts for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Scope<'a> {
    /// A signed-in principal, held to being an active owner of the workspace.
    Owner {
        principal: &'a str,
        workspace: &'a str,
    },
    /// A provider event or a worker's step: no principal.
    System,
}

/// Why a principal's operation was refused before it changed anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Not an active owner of the workspace.
    NotOwner,
    /// No such row in this workspace.
    Unknown,
    /// Another workspace holds the installation.
    ClaimedElsewhere,
    /// The flow state is unknown, used, expired, or bound to another session.
    FlowInvalid,
    /// The connection is not verified.
    NotVerified,
    /// The connection's proof is older than a day: verify it again.
    ProofStale,
    /// The provider no longer lists the repository.
    NotListed,
    /// The connection changed while GitHub was asked: ask again.
    Changed,
    /// An idempotency key already names a scan of another asset.
    KeyReused,
    /// The authority a scan was admitted under is no longer the asset's.
    AuthorityChanged,
    /// The workspace has as many scans queued or running as it may
    /// ([`crate::scans::LIVE_SCANS_PER_WORKSPACE`]).
    QueueFull,
    /// Only who selected the repository, and still has it selected, may have it followed.
    NotSelected,
    /// The repository has no automatic scans that stand: none to pause or resume.
    NotWatched,
    /// The workspace follows as many repositories as it may
    /// ([`crate::watch::WATCHES_PER_WORKSPACE`]).
    WatchesFull,
    /// A date outside what the decision allows: an accepted risk lapses on a
    /// day after today and within a year.
    OutOfRange,
    /// The repository keeps as many qualification records of this kind, signed
    /// or not, as it may ([`crate::assurance::RECORDS_PER_ASSET`]).
    RecordsFull,
    /// The repository's records of this kind claim as many different checks as
    /// they may ([`crate::assurance::CHECKS_PER_ASSET`]).
    ChecksFull,
    /// A qualification record says that it was observed in the future.
    RecordAhead,
    /// A record that nobody signed claims what a signed one claims here, and is
    /// not later or says no worse.
    ClaimedSigned,
    /// Which signers are trusted changed while a signed record was judged by those before.
    TrustChanged,
    /// A site operation the site's own rules refuse (`nv_authority::site`).
    Site(site::Refusal),
}

impl Refused {
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotOwner => "not_owner",
            Self::OutOfRange => "out_of_range",
            Self::Unknown => "unknown",
            Self::ClaimedElsewhere => "claimed_elsewhere",
            Self::FlowInvalid => "flow_invalid",
            Self::NotVerified => "connection_not_verified",
            Self::ProofStale => "proof_stale",
            Self::NotListed => "repository_not_listed",
            Self::Changed => "connection_changed",
            Self::KeyReused => "idempotency_key_reused",
            Self::AuthorityChanged => "authority_changed",
            Self::QueueFull => "scan_queue_full",
            Self::NotSelected => "not_selected",
            Self::NotWatched => "not_watched",
            Self::WatchesFull => "watches_full",
            Self::RecordsFull => "records_full",
            Self::ChecksFull => "checks_full",
            Self::RecordAhead => "record_ahead",
            Self::ClaimedSigned => "claimed_signed",
            Self::TrustChanged => "trust_changed",
            Self::Site(refusal) => refusal.reason(),
        }
    }
}

/// A store answer: done, refused (nothing changed), or no answer.
pub type Outcome<T> = Result<Result<T, Refused>, StoreError>;

/// A repository as the provider listed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryFacts {
    pub provider_repository_id: u64,
    pub full_name: String,
    pub default_branch: String,
    pub private: bool,
}

/// What a verification read from the provider, and what it concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub installation_id: u64,
    pub account_id: u64,
    pub account_login: String,
    pub account_kind: &'static str,
    pub repository_selection: &'static str,
    /// The permissions, as a JSON object's text.
    pub permissions: String,
    pub state: ConnectionState,
    pub reason: &'static str,
    /// The provider user the flow verified, on a connect.
    pub provider_user: Option<u64>,
    /// The repositories the installation lists, when it was asked.
    pub repositories: Option<Vec<RepositoryFacts>>,
    /// `connect`, `verify` or `admission`.
    pub source: &'static str,
}

/// A connection flow's one-time state, as it was started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowStart<'a> {
    pub digest: &'a str,
    pub flow: &'static str,
    pub issuer: &'a str,
    pub binding: &'a str,
    pub installation_id: Option<u64>,
    pub verifier: Option<&'a str>,
}

/// A connection as the workspace sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionView {
    pub connection_id: String,
    pub provider: &'static str,
    pub installation_id: u64,
    pub account_login: String,
    pub account_kind: String,
    pub repository_selection: String,
    pub state: String,
    pub reason: String,
    pub verified_at: Option<String>,
    pub proof_fresh: bool,
}

/// A repository asset as the workspace sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryView {
    pub asset_id: String,
    pub connection_id: String,
    pub full_name: String,
    pub default_branch: String,
    pub private: bool,
    pub presence: String,
    /// Whether a verified authority covers it.
    pub selected: bool,
    pub authority_id: Option<String>,
}

/// What the store holds for a workspace.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub connections: Vec<ConnectionView>,
    pub repositories: Vec<RepositoryView>,
}

/// A connection the control plane verifies again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionFacts {
    pub connection_id: String,
    pub workspace_id: String,
    pub installation_id: u64,
    pub account_id: u64,
    pub state: ConnectionState,
    /// The connection's revision when it was read: what a verification
    /// started from, and must still find when it records.
    pub revision: i64,
}

/// An asset's authority with what acting on it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorised {
    pub grant: GrantRow,
    /// The connection's epoch now.
    pub current_epoch: u64,
    pub installation_id: u64,
    pub provider_repository_id: u64,
    pub full_name: String,
    pub default_branch: String,
    pub connection_state: ConnectionState,
    pub listed: bool,
}

/// What a provider event did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventOutcome {
    /// The delivery was seen before.
    Duplicate,
    /// No connection holds the installation.
    Unmatched,
    Applied {
        connection_id: String,
        workspace_id: String,
        reverify: bool,
    },
}

pub(crate) fn micros_of(row: &PgRow, column: &str) -> Result<Option<Instant>, sqlx::Error> {
    Ok(row
        .try_get::<Option<i64>, _>(column)?
        .map(Instant::from_micros))
}

pub(crate) fn id_u64(row: &PgRow, column: &str) -> Result<u64, sqlx::Error> {
    let value: i64 = row.try_get(column)?;
    u64::try_from(value).map_err(|_| sqlx::Error::Decode("a provider id is positive".into()))
}

fn as_i64(value: u64) -> Result<i64, sqlx::Error> {
    i64::try_from(value)
        .map_err(|_| sqlx::Error::Decode("a provider id fits PostgreSQL's bigint".into()))
}

/// Whether its owner, the workspace that this parameter names, has selected the
/// repository `r`.
///
/// It names the workspace beside the repository, as every lookup in a table does
/// whose policy runs `nv_asset_scope` for each row (038). Where such a table is
/// small, all of it is gone through; the workspace is compared first, and the
/// function, which takes tens of microseconds, runs for none of another's. By
/// the parameter, since `PostgreSQL` may hash what an `EXISTS` asks about, and
/// then compares with a column of `r` only once the whole table is read.
pub(crate) fn selected(workspace: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM nv_asset_grants g WHERE g.workspace_id = {workspace} AND g.asset_id = r.asset_id AND g.state = 'verified')"
    )
}

/// The authority over one asset, with its connection, as one row.
pub(crate) const AUTHORITY: &str = "SELECT g.authority_id::text, g.workspace_id::text, g.asset_id::text, g.canonical_target, g.proof_issuer,
       (extract(epoch FROM g.proof_verified_at) * 1000000)::int8 AS proof_micros,
       g.grantee_principal_id::text AS grantee, g.grantee_role,
       (extract(epoch FROM g.issued_at) * 1000000)::int8 AS issued_micros,
       (extract(epoch FROM g.expires_at) * 1000000)::int8 AS expires_micros,
       g.epoch AS grant_epoch, g.state AS grant_state,
       c.epoch AS connection_epoch, c.state AS connection_state, c.installation_id,
       r.provider_repository_id, r.full_name, r.default_branch, r.presence
  FROM nv_asset_grants g
  JOIN nv_asset_repositories r ON r.asset_id = g.asset_id AND r.workspace_id = g.workspace_id
  JOIN nv_asset_connections c ON c.connection_id = r.connection_id AND c.workspace_id = r.workspace_id
 WHERE g.workspace_id = $1::uuid AND g.asset_id = $2::uuid
 ORDER BY (g.state = 'verified') DESC, g.issued_at DESC
 LIMIT 1";

/// The asset store over a bounded pool.
#[derive(Debug, Clone)]
pub struct AssetStore {
    pool: PgPool,
    options: PgConnectOptions,
    schema: String,
    pub(crate) limits: Limits,
    /// Set once a write finds the schema is not this build's.
    moved: Arc<watch::Sender<bool>>,
    /// What the last claim of a scan found, in this process alone.
    pub(crate) queue: Arc<Mutex<QueueSeen>>,
    /// The most reads of sites in a day, for everyone.
    pub(crate) site_reads: i64,
}

impl AssetStore {
    /// A store that connects when it first writes, pinned to `schema`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Configuration`] as [`crate::AuthorityStore::connect_lazy_in`].
    pub fn connect_lazy_in(
        address: &str,
        schema: &str,
        limits: Limits,
    ) -> Result<Self, StoreError> {
        let (options, pool) = pool(address, schema, limits, false, &ASSET_WRITER)?;
        Ok(Self {
            pool,
            options,
            schema: schema.to_owned(),
            limits,
            moved: Arc::new(watch::Sender::new(false)),
            queue: Arc::default(),
            site_reads: MAX_DAILY_READS_OF_ALL,
        })
    }

    /// The same store, which admits at most `daily` reads of sites in a day:
    /// what an operator's approval allows, asked before a read is counted and
    /// not found out from the prober's refusal of one that was.
    #[must_use]
    pub fn reading_at_most(self, daily: u32) -> Self {
        Self {
            site_reads: self.site_reads.min(daily.into()),
            ..self
        }
    }

    /// Whether the role holds exactly [`ASSET_WRITER`].
    ///
    /// # Errors
    ///
    /// [`StoreError::Role`] with every problem found.
    pub async fn verify_role(&self) -> Result<(), StoreError> {
        verify(&self.options, &ASSET_WRITER, &self.schema).await
    }

    /// Whether the database holds exactly the migrations this build was made
    /// with ([`crate::schema::SCHEMA_DIGESTS`]), with none running.
    ///
    /// # Errors
    ///
    /// [`StoreError::Migrating`], [`StoreError::Schema`] or
    /// [`StoreError::SchemaRecord`]; any other [`StoreError`] when it could
    /// not be read.
    pub async fn verify_schema(&self) -> Result<(), StoreError> {
        self.transact(Scope::System, |_| Box::pin(async { Ok(Ok(())) }))
            .await?
            .map_err(|_| StoreError::Unavailable)
    }

    /// Whether a write has found that the schema is not this build's: the
    /// plane is then to stop, and not start again on it.
    #[must_use]
    pub fn schema_moved(&self) -> watch::Receiver<bool> {
        self.moved.subscribe()
    }

    /// Runs `work` in one transaction for `scope`, under the store's bounds,
    /// once the schema is found to be this build's; while a migration runs it
    /// is refused at once. An owner's is held to the owner's standing again
    /// before it commits.
    pub(crate) async fn transact<T, F>(&self, scope: Scope<'_>, work: F) -> Outcome<T>
    where
        F: for<'c> FnOnce(
            &'c mut sqlx::PgConnection,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<Result<T, Refused>, sqlx::Error>> + Send + 'c>,
        >,
    {
        self.transact_as(Mode::Write(Gate::Refuse), scope, work)
            .await
    }

    /// [`Self::transact`], read only and in one snapshot: every statement of
    /// `work` reads what its first read, so a write that commits meanwhile is
    /// in all of its answer or in none of it.
    pub(crate) async fn snapshot<T, F>(&self, scope: Scope<'_>, work: F) -> Outcome<T>
    where
        F: for<'c> FnOnce(
            &'c mut sqlx::PgConnection,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<Result<T, Refused>, sqlx::Error>> + Send + 'c>,
        >,
    {
        self.transact_as(Mode::Read, scope, work).await
    }

    /// The same store for one piece of work that nobody waits for, with longer
    /// for all of it. How long a statement may take is the work's to say.
    pub(crate) fn unhurried(&self, whole: std::time::Duration) -> Self {
        let limits = Limits {
            read: whole,
            ..self.limits
        };
        Self {
            limits,
            ..self.clone()
        }
    }

    /// When the oldest transaction still writing to this database under the
    /// store's role began, in microseconds. The store gives a transaction up
    /// after its bound, and the server may still be committing it. Asked
    /// before a snapshot is taken: a writer that ends between the two is in
    /// the snapshot.
    pub(crate) async fn writing(&self) -> Result<Option<i64>, StoreError> {
        let oldest = sqlx::query_scalar(
            "SELECT (extract(epoch FROM min(xact_start)) * 1000000)::int8
               FROM pg_stat_activity WHERE datname = current_database() AND backend_xid IS NOT NULL",
        )
        .fetch_one(&self.pool);
        tokio::time::timeout(self.limits.read, oldest)
            .await
            .map_err(|_| StoreError::TimedOut)?
            .map_err(|e| classify(&e))
    }

    async fn transact_as<T, F>(&self, mode: Mode, scope: Scope<'_>, work: F) -> Outcome<T>
    where
        F: for<'c> FnOnce(
            &'c mut sqlx::PgConnection,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<Result<T, Refused>, sqlx::Error>> + Send + 'c>,
        >,
    {
        let run = async {
            let mut custody = Custody {
                connection: self.pool.acquire().await.map_err(|e| classify(&e))?,
                settled: false,
            };
            let connection: &mut sqlx::PgConnection = &mut custody.connection;
            let problem = async {
                sqlx::raw_sql(mode.begin())
                    .execute(&mut *connection)
                    .await?;
                let problem = match mode {
                    Mode::Write(gate) => schema::problem(connection, gate).await?,
                    Mode::Read => None,
                };
                if problem.is_some() {
                    sqlx::raw_sql("ROLLBACK").execute(&mut *connection).await?;
                }
                Ok(problem)
            }
            .await
            .map_err(|e: sqlx::Error| classify(&e))?;
            if let Some(problem) = problem {
                custody.settle();
                if problem != StoreError::Migrating {
                    self.moved.send_replace(true);
                }
                return Err(problem);
            }
            let result = async {
                if let Some(refused) = Self::enter(connection, mode, scope).await? {
                    sqlx::raw_sql("ROLLBACK").execute(&mut *connection).await?;
                    return Ok(Err(refused));
                }
                let mut answer = work(connection).await?;
                // An owner's change commits only while the principal is still
                // the owner: `enter` read that before any wait of `work`'s.
                // Read last, after every insert that refers to the principal:
                // a status change holds the principal's row while it waits
                // for this lock (040), so an insert after it would deadlock.
                if let Scope::Owner {
                    principal,
                    workspace,
                } = scope
                    && mode != Mode::Read
                    && answer.is_ok()
                    && standing(connection, workspace, principal).await?.as_deref() != Some("owner")
                {
                    answer = Err(Refused::NotOwner);
                }
                let end = if answer.is_ok() { "COMMIT" } else { "ROLLBACK" };
                sqlx::raw_sql(end).execute(&mut *connection).await?;
                Ok(answer)
            }
            .await
            .map_err(|e| classify(&e));
            if result.is_ok() {
                custody.settle();
            }
            result
        };
        tokio::time::timeout(self.limits.read, run)
            .await
            .unwrap_or(Err(StoreError::TimedOut))
    }

    /// Sets the transaction's actor and, for a principal, reads that it is an
    /// active owner of the workspace.
    async fn enter(
        connection: &mut sqlx::PgConnection,
        mode: Mode,
        scope: Scope<'_>,
    ) -> Result<Option<Refused>, sqlx::Error> {
        match scope {
            Scope::System => {
                sqlx::query("SELECT set_config('nv.asset_scope', 'system', true)")
                    .execute(&mut *connection)
                    .await?;
                Ok(None)
            }
            Scope::Owner {
                principal,
                workspace,
            } => {
                let act_for = match mode {
                    Mode::Write(_) => "SELECT set_config('nv.request_principal', $1, true)",
                    Mode::Read => ACT_FOR_A_READ,
                };
                sqlx::query(act_for)
                    .bind(principal)
                    .execute(&mut *connection)
                    .await?;
                let owner: Option<bool> = sqlx::query_scalar(
                    "SELECT m.role = 'owner' AND p.status = 'active'
                       FROM nv_account_workspace_members m
                       JOIN nv_identity_principals p ON p.principal_id = m.principal_id
                      WHERE m.workspace_id = $1::uuid AND m.principal_id = $2::uuid",
                )
                .bind(workspace)
                .bind(principal)
                .fetch_optional(&mut *connection)
                .await?;
                Ok((owner != Some(true)).then_some(Refused::NotOwner))
            }
        }
    }

    /// Registers the deployment's app as a trusted issuer (configuration, at start).
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn register_issuer(&self, app_id: u64, slug: &str) -> Result<(), StoreError> {
        let slug = slug.to_owned();
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO nv_asset_issuers(issuer_id, provider, method, app_id, app_slug, state)
                     VALUES ('github-app:' || $1::text, 'github', 'provider-installation', $1, $2, 'trusted')
                     ON CONFLICT (issuer_id) DO UPDATE SET app_slug = EXCLUDED.app_slug, state = 'trusted'",
                )
                .bind(as_i64(app_id)?)
                .bind(&slug)
                .execute(&mut *c)
                .await?;
                Ok(Ok(()))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Records a flow's one-time state for an owner, after clearing the
    /// workspace's states that have expired. It lives `ttl_seconds` (at most 900).
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn start_flow(
        &self,
        principal: &str,
        workspace: &str,
        start: &FlowStart<'_>,
        ttl_seconds: u32,
    ) -> Outcome<()> {
        let (principal_owned, workspace_owned) = (principal.to_owned(), workspace.to_owned());
        let start = (
            start.digest.to_owned(),
            start.flow,
            start.issuer.to_owned(),
            start.binding.to_owned(),
            start
                .installation_id
                .map(as_i64)
                .transpose()
                .map_err(|_| StoreError::Configuration)?,
            start.verifier.map(str::to_owned),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                sqlx::query("DELETE FROM nv_asset_connect_states WHERE workspace_id = $1::uuid AND expires_at <= now()")
                    .bind(&workspace_owned)
                    .execute(&mut *c)
                    .await?;
                sqlx::query(
                    "INSERT INTO nv_asset_connect_states(state_digest, flow, issuer_id, principal_id, workspace_id, session_binding,
                                                         installation_id, verifier, expires_at)
                     VALUES ($1, $2, $3, $4::uuid, $5::uuid, $6, $7, $8, now() + make_interval(secs => $9))",
                )
                .bind(&start.0)
                .bind(start.1)
                .bind(&start.2)
                .bind(&principal_owned)
                .bind(&workspace_owned)
                .bind(&start.3)
                .bind(start.4)
                .bind(&start.5)
                .bind(f64::from(ttl_seconds.min(900)))
                .execute(&mut *c)
                .await?;
                Ok(Ok(()))
            })
        })
        .await
    }

    /// Consumes a flow's state once, atomically: it must exist, be unused and
    /// unexpired, and name this flow, principal, workspace and session. The
    /// verifier is cleared as it is read. Returns the installation and
    /// verifier an authorize state carries.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn consume_flow(
        &self,
        principal: &str,
        workspace: &str,
        digest: &str,
        flow: &'static str,
        binding: &str,
    ) -> Outcome<(Option<u64>, Option<String>)> {
        let (p, w, d, b) = (
            principal.to_owned(),
            workspace.to_owned(),
            digest.to_owned(),
            binding.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let row = sqlx::query(
                    "WITH old AS (SELECT state_digest, verifier AS kept FROM nv_asset_connect_states WHERE state_digest = $1 FOR UPDATE)
                     UPDATE nv_asset_connect_states s SET consumed_at = now(), verifier = NULL
                       FROM old
                      WHERE s.state_digest = old.state_digest AND s.consumed_at IS NULL AND s.expires_at > now()
                        AND s.flow = $2 AND s.principal_id = $3::uuid AND s.workspace_id = $4::uuid AND s.session_binding = $5
                  RETURNING s.installation_id, old.kept",
                )
                .bind(&d)
                .bind(flow)
                .bind(&p)
                .bind(&w)
                .bind(&b)
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    return Ok(Err(Refused::FlowInvalid));
                };
                let installation = row.try_get::<Option<i64>, _>("installation_id")?.and_then(|id| u64::try_from(id).ok());
                Ok(Ok((installation, row.try_get("kept")?)))
            })
        })
        .await
    }

    /// The revision of this workspace's live connection of an installation,
    /// if it has one, read before the provider is asked: what
    /// [`Self::bind`] must still find when it records the answer.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn binding_revision(
        &self,
        principal: &str,
        workspace: &str,
        issuer: &str,
        installation_id: u64,
    ) -> Outcome<Option<i64>> {
        let (w, i) = (workspace.to_owned(), issuer.to_owned());
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let revision: Option<i64> = sqlx::query_scalar(
                    "SELECT revision FROM nv_asset_connections
                      WHERE workspace_id = $1::uuid AND issuer_id = $2 AND installation_id = $3 AND state <> 'revoked'",
                )
                .bind(&w)
                .bind(&i)
                .bind(as_i64(installation_id)?)
                .fetch_optional(&mut *c)
                .await?;
                Ok(Ok(revision))
            })
        })
        .await
    }

    /// Binds an installation to the workspace (or updates its binding) with
    /// what the provider said, in one transaction. Another workspace's binding
    /// of the same installation refuses it.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the binding's who, where, what was read before asking and what was seen"
    )]
    pub async fn bind(
        &self,
        principal: &str,
        workspace: &str,
        issuer: &str,
        expected: Option<i64>,
        seen: Observation,
        correlation: &str,
    ) -> Outcome<String> {
        let (p, w, i, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            issuer.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let existing: Option<(String, i64, i64)> = sqlx::query_as(
                    "SELECT connection_id::text, account_id, revision FROM nv_asset_connections
                      WHERE workspace_id = $1::uuid AND issuer_id = $2 AND installation_id = $3 AND state <> 'revoked' FOR UPDATE",
                )
                .bind(&w)
                .bind(&i)
                .bind(as_i64(seen.installation_id)?)
                .fetch_optional(&mut *c)
                .await?;
                // GitHub's answer is recorded only over what stood when it was asked:
                // a connection written to since (an event, a disconnect, another
                // connect) or made or ended since refuses it, and records nothing.
                if existing.as_ref().map(|(_, _, revision)| *revision) != expected {
                    audit(c, Some(&w), "connect", "deny", Refused::Changed.reason(), &k, Some(&p), existing.as_ref().map(|(id, _, _)| id.as_str()), None).await?;
                    return Ok(Ok(Err(Refused::Changed)));
                }
                let mut seen = seen;
                let connection = if let Some((id, account, _)) = existing {
                    // Connected again: the installation must still be the account it was bound for.
                    if account != as_i64(seen.account_id)? {
                        seen.state = ConnectionState::Failed;
                        seen.reason = "account_changed";
                        seen.repositories = None;
                    }
                    id
                } else {
                    let inserted = sqlx::query_scalar::<_, String>(
                        "INSERT INTO nv_asset_connections(connection_id, workspace_id, issuer_id, installation_id, account_id, account_login,
                                                          account_kind, repository_selection, permissions, state, reason, epoch, proof_version,
                                                          connected_by)
                         VALUES (gen_random_uuid(), $1::uuid, $2, $3, $4, $5, $6, $7, $8::jsonb, 'pending', 'connecting', 1, 0, $9::uuid)
                         RETURNING connection_id::text",
                    )
                    .bind(&w)
                    .bind(&i)
                    .bind(as_i64(seen.installation_id)?)
                    .bind(as_i64(seen.account_id)?)
                    .bind(&seen.account_login)
                    .bind(seen.account_kind)
                    .bind(seen.repository_selection)
                    .bind(&seen.permissions)
                    .bind(&p)
                    .fetch_one(&mut *c)
                    .await;
                    match inserted {
                        Ok(id) => id,
                        // The unique binding: another workspace holds the installation.
                        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("23505") => {
                            return Ok(Err(Refused::ClaimedElsewhere));
                        }
                        Err(error) => return Err(error),
                    }
                };
                observe(c, &w, &connection, &i, &seen, true, &k).await?;
                let decision = if seen.state == ConnectionState::Verified { "allow" } else { "deny" };
                audit(c, Some(&w), "connect", decision, seen.reason, &k, Some(&p), Some(&connection), None).await?;
                Ok(Ok(Ok(connection)))
            })
        })
        .await
        // A refusal it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// The connection, for the control plane to verify it again.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn connection(
        &self,
        principal: &str,
        workspace: &str,
        connection_id: &str,
    ) -> Outcome<ConnectionFacts> {
        let (w, id) = (workspace.to_owned(), connection_id.to_owned());
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| Box::pin(async move { connection_facts(c, Some(&w), &id).await }),
        )
        .await
    }

    /// The connection behind an asset, for an owner verifying it again.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn connection_for_asset(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<ConnectionFacts> {
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let id: Option<String> = sqlx::query_scalar(
                    "SELECT connection_id::text FROM nv_asset_repositories WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
                )
                .bind(&w)
                .bind(&a)
                .fetch_optional(&mut *c)
                .await?;
                match id {
                    Some(id) => connection_facts(c, Some(&w), &id).await,
                    None => Ok(Err(Refused::Unknown)),
                }
            })
        })
        .await
    }

    /// The connection a system step names (no principal).
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn connection_by_system(&self, connection_id: &str) -> Outcome<ConnectionFacts> {
        let id = connection_id.to_owned();
        self.transact(Scope::System, move |c| {
            Box::pin(async move { connection_facts(c, None, &id).await })
        })
        .await
    }

    /// Records a verification of an existing connection (by an owner, or by
    /// the system at admission): the proof, the state, the repositories, and
    /// the epoch and grants that follow.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn record_verification(
        &self,
        actor: Option<(&str, &str)>,
        connection_id: &str,
        expected_revision: i64,
        issuer: &str,
        seen: Observation,
        correlation: &str,
    ) -> Outcome<()> {
        let scope = actor.map_or(Scope::System, |(principal, workspace)| Scope::Owner {
            principal,
            workspace,
        });
        let (id, i, k, who) = (
            connection_id.to_owned(),
            issuer.to_owned(),
            correlation.to_owned(),
            actor.map(|(p, _)| p.to_owned()),
        );
        self.transact(scope, move |c| {
            Box::pin(async move {
                // Locked, so a disconnect or an event waits for this record or
                // lands first; either way the revision says whether what GitHub
                // answered is still about the connection as it now stands.
                let current: Option<(String, i64, String, String)> = sqlx::query_as(
                    "SELECT workspace_id::text, revision, state, reason FROM nv_asset_connections
                      WHERE connection_id = $1::uuid AND state <> 'revoked' FOR UPDATE",
                )
                .bind(&id)
                .fetch_optional(&mut *c)
                .await?;
                let Some((workspace, revision, state, reason)) = current else {
                    return Ok(Err(Refused::Unknown));
                };
                // A look at each of an installation's repositories learns that it is
                // still held as it is held already: that is written down once.
                if who.is_none()
                    && seen.source == "admission"
                    && seen.state != ConnectionState::Verified
                    && (state.as_str(), reason.as_str()) == (seen.state.as_str(), seen.reason)
                {
                    return Ok(Ok(Ok(())));
                }
                if revision != expected_revision {
                    audit(
                        c,
                        Some(&workspace),
                        "verify",
                        "deny",
                        Refused::Changed.reason(),
                        &k,
                        who.as_deref(),
                        Some(&id),
                        None,
                    )
                    .await?;
                    return Ok(Ok(Err(Refused::Changed)));
                }
                observe(c, &workspace, &id, &i, &seen, who.is_some(), &k).await?;
                let decision = if seen.state == ConnectionState::Verified {
                    "allow"
                } else {
                    "deny"
                };
                audit(
                    c,
                    Some(&workspace),
                    "verify",
                    decision,
                    seen.reason,
                    &k,
                    who.as_deref(),
                    Some(&id),
                    None,
                )
                .await?;
                Ok(Ok(Ok(())))
            })
        })
        .await
        // A refusal it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// What the workspace holds.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn overview(&self, principal: &str, workspace: &str) -> Outcome<Overview> {
        let w = workspace.to_owned();
        self.snapshot(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let now = Instant::from_micros(sqlx::query_scalar::<_, i64>("SELECT (extract(epoch FROM now()) * 1000000)::int8").fetch_one(&mut *c).await?);
                let mut connections = Vec::new();
                for row in sqlx::query(
                    "SELECT connection_id::text, installation_id, account_login, account_kind, repository_selection, state, reason,
                            to_char(verified_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS verified_text,
                            (extract(epoch FROM verified_at) * 1000000)::int8 AS verified_micros
                       FROM nv_asset_connections WHERE workspace_id = $1::uuid ORDER BY created_at",
                )
                .bind(&w)
                .fetch_all(&mut *c)
                .await?
                {
                    let state: String = row.try_get("state")?;
                    let fresh = state == "verified" && micros_of(&row, "verified_micros")?.is_some_and(|at| proof_fresh(at, now));
                    connections.push(ConnectionView {
                        connection_id: row.try_get("connection_id")?,
                        provider: "github",
                        installation_id: id_u64(&row, "installation_id")?,
                        account_login: row.try_get("account_login")?,
                        account_kind: row.try_get("account_kind")?,
                        repository_selection: row.try_get("repository_selection")?,
                        state,
                        reason: row.try_get("reason")?,
                        verified_at: row.try_get("verified_text")?,
                        proof_fresh: fresh,
                    });
                }
                let mut repositories = Vec::new();
                for row in sqlx::query(
                    "SELECT r.asset_id::text, r.connection_id::text, r.full_name, r.default_branch, r.private, r.presence,
                            g.authority_id::text AS authority_id
                       FROM nv_asset_repositories r
                       LEFT JOIN nv_asset_grants g ON g.workspace_id = r.workspace_id AND g.asset_id = r.asset_id AND g.state = 'verified'
                      WHERE r.workspace_id = $1::uuid ORDER BY r.full_name",
                )
                .bind(&w)
                .fetch_all(&mut *c)
                .await?
                {
                    let authority_id: Option<String> = row.try_get("authority_id")?;
                    repositories.push(RepositoryView {
                        asset_id: row.try_get("asset_id")?,
                        connection_id: row.try_get("connection_id")?,
                        full_name: row.try_get("full_name")?,
                        default_branch: row.try_get("default_branch")?,
                        private: row.try_get("private")?,
                        presence: row.try_get("presence")?,
                        selected: authority_id.is_some(),
                        authority_id,
                    });
                }
                Ok(Ok(Overview { connections, repositories }))
            })
        })
        .await
    }

    /// Issues the owner an authority over a listed repository of a verified
    /// connection whose proof is fresh. Selecting a selected repository is no change.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn select(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        correlation: &str,
    ) -> Outcome<String> {
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let row = sqlx::query(
                    "SELECT r.presence, r.provider_repository_id, c.state, c.epoch, c.issuer_id, c.connection_id::text,
                            (extract(epoch FROM c.verified_at) * 1000000)::int8 AS verified_micros,
                            (extract(epoch FROM now()) * 1000000)::int8 AS now_micros,
                            (SELECT g.authority_id::text FROM nv_asset_grants g WHERE g.workspace_id = $1::uuid AND g.asset_id = r.asset_id AND g.state = 'verified') AS live
                       FROM nv_asset_repositories r
                       JOIN nv_asset_connections c ON c.connection_id = r.connection_id AND c.workspace_id = r.workspace_id
                      WHERE r.workspace_id = $1::uuid AND r.asset_id = $2::uuid
                        FOR UPDATE OF r",
                )
                .bind(&w)
                .bind(&a)
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else {
                    return Ok(Err(Refused::Unknown));
                };
                if let Some(live) = row.try_get::<Option<String>, _>("live")? {
                    return Ok(Ok(Ok(live)));
                }
                let now = Instant::from_micros(row.try_get("now_micros")?);
                let connection: String = row.try_get("connection_id")?;
                let refusal = if row.try_get::<String, _>("presence")? != "listed" {
                    Some(Refused::NotListed)
                } else if row.try_get::<String, _>("state")? != "verified" {
                    Some(Refused::NotVerified)
                } else if !micros_of(&row, "verified_micros")?.is_some_and(|at| proof_fresh(at, now)) {
                    Some(Refused::ProofStale)
                } else {
                    None
                };
                if let Some(refused) = refusal {
                    audit(c, Some(&w), "select", "deny", refused.reason(), &k, Some(&p), Some(&connection), Some(&a)).await?;
                    return Ok(Ok(Err(refused)));
                }
                let authority: String = sqlx::query_scalar(
                    "INSERT INTO nv_asset_grants(authority_id, workspace_id, asset_id, version, canonical_target, basis, proof_method, proof_issuer,
                                                 proof_verified_at, grantee_principal_id, grantee_role, purposes, actions, issued_at, expires_at,
                                                 epoch, state)
                     SELECT gen_random_uuid(), $1::uuid, $2::uuid, 2, 'github:repository:' || $3::text, 'provider-access', 'provider-installation',
                            c.issuer_id, c.verified_at, $4::uuid, 'owner', ARRAY['inventory', 'static-analysis'],
                            ARRAY['read-metadata', 'read-content', 'run-analysis', 'publish'], now(), now() + interval '30 days', c.epoch, 'verified'
                       FROM nv_asset_connections c WHERE c.connection_id = $5::uuid
                     RETURNING authority_id::text",
                )
                .bind(&w)
                .bind(&a)
                .bind(row.try_get::<i64, _>("provider_repository_id")?)
                .bind(&p)
                .bind(&connection)
                .fetch_one(&mut *c)
                .await?;
                audit(c, Some(&w), "select", "allow", "granted", &k, Some(&p), Some(&connection), Some(&a)).await?;
                Ok(Ok(Ok(authority)))
            })
        })
        .await
        // A refusal it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// Ends the owner's authority over a repository.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn deselect(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        correlation: &str,
    ) -> Outcome<()> {
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let ended = sqlx::query(
                    "UPDATE nv_asset_grants SET state = 'revoked', revoked_at = now(), revoked_reason = 'deselected'
                      WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND state = 'verified'",
                )
                .bind(&w)
                .bind(&a)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if ended == 0 {
                    return Ok(Err(Refused::Unknown));
                }
                end_watches(c, std::slice::from_ref(&a), "access_ended", Some(&p), &k).await?;
                audit(c, Some(&w), "deselect", "record", "deselected", &k, Some(&p), None, Some(&a)).await?;
                Ok(Ok(()))
            })
        })
        .await
    }

    /// Ends the workspace's connection: revoked, its epoch moved (fencing work
    /// admitted under it) and every authority under it ended. The installation
    /// itself is the account's to remove on GitHub.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn disconnect(
        &self,
        principal: &str,
        workspace: &str,
        connection_id: &str,
        correlation: &str,
    ) -> Outcome<()> {
        let (p, w, id, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            connection_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let ended = sqlx::query(
                    "UPDATE nv_asset_connections SET state = 'revoked', reason = 'disconnected', epoch = epoch + 1, revision = revision + 1, updated_at = now()
                      WHERE workspace_id = $1::uuid AND connection_id = $2::uuid AND state <> 'revoked'",
                )
                .bind(&w)
                .bind(&id)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if ended == 0 {
                    return Ok(Err(Refused::Unknown));
                }
                let assets = revoke(c, [&w, &id], &Revoke::Every, "disconnected").await?;
                end_watches(c, &assets, "access_ended", Some(&p), &k).await?;
                audit(c, Some(&w), "disconnect", "record", "disconnected", &k, Some(&p), Some(&id), None).await?;
                Ok(Ok(()))
            })
        })
        .await
    }

    /// Marks a connection stale because the provider no longer lets the app
    /// reach it: its epoch moves, fencing work admitted under it.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn fence(
        &self,
        actor: Option<(&str, &str)>,
        connection_id: &str,
        reason: &'static str,
        correlation: &str,
    ) -> Outcome<()> {
        let scope = actor.map_or(Scope::System, |(principal, workspace)| Scope::Owner {
            principal,
            workspace,
        });
        let (id, k, who) = (
            connection_id.to_owned(),
            correlation.to_owned(),
            actor.map(|(p, _)| p.to_owned()),
        );
        self.transact(scope, move |c| {
            Box::pin(async move {
                let workspace: Option<String> = sqlx::query_scalar(
                    "UPDATE nv_asset_connections SET state = 'stale', reason = $2, epoch = epoch + 1, revision = revision + 1, updated_at = now()
                      WHERE connection_id = $1::uuid AND state <> 'revoked' AND ($3 OR state <> 'stale' OR reason <> $2) RETURNING workspace_id::text",
                )
                .bind(&id)
                .bind(reason)
                // Asked for by nobody, a fence that stands is not written down again.
                .bind(who.is_some())
                .fetch_optional(&mut *c)
                .await?;
                let Some(workspace) = workspace else {
                    return Ok(Err(Refused::Unknown));
                };
                audit(c, Some(&workspace), "verify", "deny", reason, &k, who.as_deref(), Some(&id), None).await?;
                Ok(Ok(()))
            })
        })
        .await
    }

    /// The authority over an asset and what acting on it needs, read for a
    /// principal (`Some`) or by the system (a worker's step).
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn authority(
        &self,
        actor: Option<(&str, &str)>,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<Option<Authorised>> {
        let scope = actor.map_or(Scope::System, |(principal, workspace)| Scope::Owner {
            principal,
            workspace,
        });
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        self.transact(scope, move |c| {
            Box::pin(async move {
                let Some(row) = sqlx::query(AUTHORITY)
                    .bind(&w)
                    .bind(&a)
                    .fetch_optional(&mut *c)
                    .await?
                else {
                    return Ok(Ok(None));
                };
                Ok(Ok(Some(authorised(&row)?)))
            })
        })
        .await
    }

    /// Applies a verified provider event once: the delivery is recorded (a
    /// second delivery of the same id changes nothing), and its effect lands
    /// on the connection that holds the installation. It waits for a migration
    /// to end, within the store's bound on a lock, where other writes are
    /// refused: the provider does not deliver a refused event again by itself,
    /// and an event only ever narrows an authority.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_event(
        &self,
        delivery_id: &str,
        issuer: &str,
        event: &str,
        action: &str,
        installation_id: Option<u64>,
        payload_digest: &str,
        effect: nv_authority::connection::Effect,
        correlation: &str,
    ) -> Result<EventOutcome, StoreError> {
        let (delivery, issuer_id, event_name, action_name, digest, correlation_id) = (
            delivery_id.to_owned(),
            issuer.to_owned(),
            event.to_owned(),
            action.to_owned(),
            payload_digest.to_owned(),
            correlation.to_owned(),
        );
        let installation = installation_id
            .map(as_i64)
            .transpose()
            .map_err(|_| StoreError::Configuration)?;
        self.transact_as(Mode::Write(Gate::Wait), Scope::System, move |c| {
            Box::pin(async move {
                let target = match installation {
                    Some(id) => sqlx::query(
                        "SELECT connection_id::text, workspace_id::text, state FROM nv_asset_connections
                          WHERE issuer_id = $1 AND installation_id = $2 AND state <> 'revoked' FOR UPDATE",
                    )
                    .bind(&issuer_id)
                    .bind(id)
                    .fetch_optional(&mut *c)
                    .await?,
                    None => None,
                };
                let outcome = if target.is_some() { "applied" } else { "unmatched" };
                let fresh = sqlx::query(
                    "INSERT INTO nv_asset_webhook_deliveries(delivery_id, issuer_id, event, action, installation_id, payload_digest, outcome)
                     VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (delivery_id) DO NOTHING",
                )
                .bind(&delivery)
                .bind(&issuer_id)
                .bind(&event_name)
                .bind(&action_name)
                .bind(installation)
                .bind(&digest)
                .bind(outcome)
                .execute(&mut *c)
                .await?
                .rows_affected()
                    == 1;
                if !fresh {
                    return Ok(Ok(EventOutcome::Duplicate));
                }
                let Some(row) = target else {
                    audit(c, None, "webhook", "record", "unmatched", &correlation_id, None, None, None).await?;
                    return Ok(Ok(EventOutcome::Unmatched));
                };
                let connection: String = row.try_get("connection_id")?;
                let workspace: String = row.try_get("workspace_id")?;
                // Every event applied moves the revision, a removal that only
                // revokes included, so no verification read before it records.
                sqlx::query("UPDATE nv_asset_connections SET revision = revision + 1, updated_at = now() WHERE connection_id = $1::uuid")
                    .bind(&connection)
                    .execute(&mut *c)
                    .await?;
                if let Some((state, reason)) = effect.state {
                    sqlx::query("UPDATE nv_asset_connections SET state = $2, reason = $3, updated_at = now() WHERE connection_id = $1::uuid")
                        .bind(&connection)
                        .bind(state.as_str())
                        .bind(reason)
                        .execute(&mut *c)
                        .await?;
                }
                if effect.fence {
                    sqlx::query("UPDATE nv_asset_connections SET epoch = epoch + 1, updated_at = now() WHERE connection_id = $1::uuid")
                        .bind(&connection)
                        .execute(&mut *c)
                        .await?;
                }
                revoke_for_provider(c, &workspace, &connection, &effect.revoke, "webhook", &correlation_id).await?;
                let reason = effect.state.map_or(if effect.reverify { "reverify" } else { "recorded" }, |(_, reason)| reason);
                audit(c, Some(&workspace), "webhook", "record", reason, &correlation_id, None, Some(&connection), None).await?;
                Ok(Ok(EventOutcome::Applied { connection_id: connection, workspace_id: workspace, reverify: effect.reverify }))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Records a decision taken outside a store operation (a refused callback,
    /// a denied admission).
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn record(
        &self,
        workspace: Option<&str>,
        stage: &str,
        decision: &'static str,
        reason: &str,
        correlation: &str,
        actor: Option<&str>,
        connection: Option<&str>,
        asset: Option<&str>,
    ) -> Result<(), StoreError> {
        let owned = (
            workspace.map(str::to_owned),
            stage.to_owned(),
            reason.to_owned(),
            correlation.to_owned(),
            actor.map(str::to_owned),
            connection.map(str::to_owned),
            asset.map(str::to_owned),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                audit(
                    c,
                    owned.0.as_deref(),
                    &owned.1,
                    decision,
                    &owned.2,
                    &owned.3,
                    owned.4.as_deref(),
                    owned.5.as_deref(),
                    owned.6.as_deref(),
                )
                .await?;
                Ok(Ok(()))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }
}

async fn connection_facts(
    c: &mut sqlx::PgConnection,
    workspace: Option<&str>,
    id: &str,
) -> Result<Result<ConnectionFacts, Refused>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT connection_id::text, workspace_id::text, installation_id, account_id, state, revision FROM nv_asset_connections
          WHERE connection_id = $1::uuid AND ($2::uuid IS NULL OR workspace_id = $2::uuid)",
    )
    .bind(id)
    .bind(workspace)
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(Err(Refused::Unknown));
    };
    let state: String = row.try_get("state")?;
    Ok(Ok(ConnectionFacts {
        connection_id: row.try_get("connection_id")?,
        workspace_id: row.try_get("workspace_id")?,
        installation_id: id_u64(&row, "installation_id")?,
        account_id: id_u64(&row, "account_id")?,
        state: ConnectionState::from_text(&state)
            .ok_or_else(|| sqlx::Error::Decode("a connection state".into()))?,
        revision: row.try_get("revision")?,
    }))
}

pub(crate) fn authorised(row: &PgRow) -> Result<Authorised, sqlx::Error> {
    let instant = |column: &str| {
        micros_of(row, column)?.ok_or_else(|| sqlx::Error::Decode("a finite instant".into()))
    };
    let epoch = |column: &str| -> Result<u64, sqlx::Error> { id_u64(row, column) };
    let connection_state: String = row.try_get("connection_state")?;
    Ok(Authorised {
        grant: GrantRow {
            authority_id: row.try_get("authority_id")?,
            workspace_id: row.try_get("workspace_id")?,
            asset_id: row.try_get("asset_id")?,
            canonical_target: row.try_get("canonical_target")?,
            issuer: row.try_get("proof_issuer")?,
            proof_verified_at: instant("proof_micros")?,
            grantee_principal_id: row.try_get("grantee")?,
            grantee_role: row.try_get("grantee_role")?,
            issued_at: instant("issued_micros")?,
            expires_at: instant("expires_micros")?,
            epoch: epoch("grant_epoch")?,
            revoked: row.try_get::<String, _>("grant_state")? != "verified",
        },
        current_epoch: epoch("connection_epoch")?,
        installation_id: id_u64(row, "installation_id")?,
        provider_repository_id: id_u64(row, "provider_repository_id")?,
        full_name: row.try_get("full_name")?,
        default_branch: row.try_get("default_branch")?,
        connection_state: ConnectionState::from_text(&connection_state)
            .ok_or_else(|| sqlx::Error::Decode("a connection state".into()))?,
        listed: row.try_get::<String, _>("presence")? == "listed",
    })
}

/// Writes what a verification saw: the connection's state, a proof, the
/// repositories and the authorities that follow. The connection's facts change
/// only when they verified (or when it is first bound), so a refused answer
/// never becomes the next verification's expectation. The epoch moves when what
/// the connection grants may have changed, or when it stops being verified; a
/// verification that sees nothing new re-issues the live authorities on the
/// new proof (asset.rs needs a proof no newer than its authority) and keeps
/// their epoch, so admitted work goes on.
#[allow(clippy::too_many_lines)] // one transaction's steps, kept in order where they are read
async fn observe(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    connection: &str,
    issuer: &str,
    seen: &Observation,
    by_owner: bool,
    correlation: &str,
) -> Result<(), sqlx::Error> {
    let verified = seen.state == ConnectionState::Verified;
    let row = sqlx::query(
        "UPDATE nv_asset_connections n
            SET account_id = CASE WHEN $9 OR n.state = 'pending' THEN $2 ELSE n.account_id END,
                account_login = CASE WHEN $9 OR n.state = 'pending' THEN $3 ELSE n.account_login END,
                account_kind = CASE WHEN $9 OR n.state = 'pending' THEN $4 ELSE n.account_kind END,
                repository_selection = CASE WHEN $9 OR n.state = 'pending' THEN $5 ELSE n.repository_selection END,
                permissions = CASE WHEN $9 OR n.state = 'pending' THEN $6::jsonb ELSE n.permissions END,
                state = $7, reason = $8, proof_version = n.proof_version + 1, revision = n.revision + 1,
                verified_at = CASE WHEN $9 THEN now() ELSE n.verified_at END,
                verified_provider_user = COALESCE($10, n.verified_provider_user),
                epoch = n.epoch + CASE WHEN n.state = 'pending' THEN 0
                                       WHEN NOT $9 OR n.state <> 'verified' OR (n.account_id, n.repository_selection, n.permissions)
                                            IS DISTINCT FROM ($2, $5, $6::jsonb) THEN 1 ELSE 0 END,
                updated_at = now()
         WHERE n.connection_id = $1::uuid
     RETURNING n.proof_version, n.epoch",
    )
    .bind(connection)
    .bind(as_i64(seen.account_id)?)
    .bind(&seen.account_login)
    .bind(seen.account_kind)
    .bind(seen.repository_selection)
    .bind(&seen.permissions)
    .bind(seen.state.as_str())
    .bind(seen.reason)
    .bind(verified)
    .bind(seen.provider_user.map(as_i64).transpose()?)
    .fetch_one(&mut *c)
    .await?;
    let version: i32 = row.try_get("proof_version")?;
    sqlx::query(
        "INSERT INTO nv_asset_proofs(proof_id, connection_id, workspace_id, version, method, issuer_id, source, installation_id, account_id,
                                     repository_selection, permissions, outcome, verified_at)
         VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3, 'provider-installation', $4, $5, $6, $7, $8, $9::jsonb, $10, now())",
    )
    .bind(connection)
    .bind(workspace)
    .bind(version)
    .bind(issuer)
    .bind(seen.source)
    .bind(as_i64(seen.installation_id)?)
    .bind(as_i64(seen.account_id)?)
    .bind(seen.repository_selection)
    .bind(&seen.permissions)
    .bind(seen.reason)
    .execute(&mut *c)
    .await?;
    if let Some(repositories) = &seen.repositories {
        let mut listed = BTreeSet::new();
        for repository in repositories {
            let id = as_i64(repository.provider_repository_id)?;
            listed.insert(id);
            sqlx::query(
                "INSERT INTO nv_asset_repositories(asset_id, workspace_id, connection_id, provider_repository_id, full_name, default_branch, private, presence)
                 VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3, $4, $5, $6, 'listed')
                 ON CONFLICT (connection_id, provider_repository_id) DO UPDATE
                   SET full_name = EXCLUDED.full_name, default_branch = EXCLUDED.default_branch, private = EXCLUDED.private,
                       presence = 'listed', updated_at = now()",
            )
            .bind(workspace)
            .bind(connection)
            .bind(id)
            .bind(&repository.full_name)
            .bind(&repository.default_branch)
            .bind(repository.private)
            .execute(&mut *c)
            .await?;
        }
        let kept: Vec<i64> = listed.into_iter().collect();
        let gone: Vec<i64> = sqlx::query_scalar(
            "UPDATE nv_asset_repositories SET presence = 'removed', updated_at = now()
              WHERE connection_id = $1::uuid AND presence = 'listed' AND NOT (provider_repository_id = ANY($2))
          RETURNING provider_repository_id",
        )
        .bind(connection)
        .bind(&kept)
        .fetch_all(&mut *c)
        .await?;
        let gone: Vec<u64> = gone
            .into_iter()
            .filter_map(|id| u64::try_from(id).ok())
            .collect();
        if !gone.is_empty() {
            revoke_for_provider(
                c,
                workspace,
                connection,
                &Revoke::Repositories(gone),
                "verify",
                correlation,
            )
            .await?;
        }
    }
    if verified {
        // An owner's verification renews what they selected. One nobody asked
        // for never brings back an authority that is over, and gives a longer
        // one only to a repository its owner has followed, for as long as they
        // approved that (056).
        sqlx::query(
            "UPDATE nv_asset_grants g
                SET proof_verified_at = c.verified_at, issued_at = now(), epoch = c.epoch,
                    expires_at = CASE WHEN $2 THEN now() + interval '30 days'
                                      ELSE GREATEST(g.expires_at, (SELECT LEAST(now() + interval '30 days', w.expires_at) FROM nv_asset_watches w
                                                                    WHERE w.asset_id = g.asset_id AND w.ended_at IS NULL AND w.paused_at IS NULL)) END
               FROM nv_asset_repositories r, nv_asset_connections c
              WHERE g.workspace_id = $3::uuid AND g.asset_id = r.asset_id AND r.connection_id = c.connection_id AND c.connection_id = $1::uuid
                AND g.state = 'verified' AND r.presence = 'listed' AND ($2 OR g.expires_at > now())",
        )
        .bind(connection)
        .bind(by_owner)
        .bind(workspace)
        .execute(&mut *c)
        .await?;
        // Not after a look's own: two that fail in turn would keep waking each
        // other. After an owner's, whatever they asked it for.
        if by_owner || seen.source != "admission" {
            look_again(c, connection).await?;
        }
    }
    Ok(())
}

/// Ends the live authorities `which` names under a connection, and says whose:
/// the repositories that had one.
async fn revoke(
    c: &mut sqlx::PgConnection,
    [workspace, connection]: [&str; 2],
    which: &Revoke,
    reason: &str,
) -> Result<Vec<String>, sqlx::Error> {
    let ids: Option<Vec<i64>> = match which {
        Revoke::Nothing => return Ok(Vec::new()),
        Revoke::Every => None,
        Revoke::Repositories(ids) => {
            Some(ids.iter().map(|id| as_i64(*id)).collect::<Result<_, _>>()?)
        }
    };
    if let Some(ids) = &ids {
        sqlx::query(
            "UPDATE nv_asset_repositories SET presence = 'removed', updated_at = now()
              WHERE connection_id = $1::uuid AND provider_repository_id = ANY($2)",
        )
        .bind(connection)
        .bind(ids)
        .execute(&mut *c)
        .await?;
    }
    sqlx::query_scalar(
        "UPDATE nv_asset_grants g SET state = 'revoked', revoked_at = now(), revoked_reason = $3
           FROM nv_asset_repositories r
          WHERE g.workspace_id = $4::uuid AND g.asset_id = r.asset_id AND r.connection_id = $1::uuid AND g.state = 'verified'
            AND ($2::int8[] IS NULL OR r.provider_repository_id = ANY($2))
      RETURNING g.asset_id::text",
    )
    .bind(connection)
    .bind(ids)
    .bind(reason)
    .bind(workspace)
    .fetch_all(&mut *c)
    .await
}

/// Ends what GitHub took away, as [`revoke`] does, with a decision for each
/// repository that could be scanned until then: the connection's own record
/// names none of them.
async fn revoke_for_provider(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    connection: &str,
    which: &Revoke,
    stage: &str,
    correlation: &str,
) -> Result<(), sqlx::Error> {
    const REASON: &str = "provider_removed";
    let assets = revoke(c, [workspace, connection], which, REASON).await?;
    end_watches(c, &assets, "access_ended", None, correlation).await?;
    for asset in assets {
        audit(
            c,
            Some(workspace),
            stage,
            "record",
            REASON,
            correlation,
            None,
            Some(connection),
            Some(&asset),
        )
        .await?;
    }
    Ok(())
}

/// Writes one decision. Its instant is the clock's as it is written, not the
/// transaction's start: decisions of one transaction read back in order, and
/// one that waited for a lock is not dated before what it waited for.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn audit(
    c: &mut sqlx::PgConnection,
    workspace: Option<&str>,
    stage: &str,
    decision: &str,
    reason: &str,
    correlation: &str,
    actor: Option<&str>,
    connection: Option<&str>,
    asset: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, actor_principal_id, connection_id, asset_id)
         VALUES (gen_random_uuid(), $1::uuid, clock_timestamp(), $2, $3, $4, $5, $6::uuid, $7::uuid, $8::uuid)",
    )
    .bind(workspace)
    .bind(stage)
    .bind(decision)
    .bind(reason)
    .bind(correlation)
    .bind(actor)
    .bind(connection)
    .bind(asset)
    .execute(&mut *c)
    .await?;
    Ok(())
}
