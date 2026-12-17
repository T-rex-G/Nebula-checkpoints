//! What happened in a workspace, newest first (NX-6): the asset audit the
//! plane already writes, read back for the workspace's owner.
//!
//! Every connection, admission, scan, refusal and finding decision the plane
//! makes is a row of `nv_asset_audit`, written in the same transaction as the
//! change it records. This reads them for one workspace, held to its active
//! owner as every other read is. It names no principal: an event is the
//! reader's own, another member's, or the service's (a provider delivery or a
//! worker's step). Correlation ids, authority and connection ids stay inside.

use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::assets::{AssetStore, Outcome, Scope};

/// The most events one read returns.
pub const MAX_EVENTS: i64 = 200;

/// Who an event is attributed to, as the reader sees it.
pub mod actor {
    /// The reader recorded it.
    pub const YOU: &str = "you";
    /// Another member of the workspace recorded it.
    pub const MEMBER: &str = "member";
    /// No principal: a provider delivery or a worker's step.
    pub const SERVICE: &str = "service";
}

/// The stage a finding decision is recorded under (findings.rs).
pub const TRIAGE: &str = "triage";
const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// One recorded decision of the plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub at: String,
    /// Where in the plane it was decided, such as `connect`, `scan` or `triage`.
    pub stage: String,
    /// `allow`, `deny` or `record`.
    pub decision: String,
    /// Why, as a code: `verified`, `not_owner`, `finding_decided`, ...
    pub reason: String,
    /// `you`, `member` or `service`.
    pub actor: String,
    pub asset_id: Option<String>,
    /// The repository's name while the asset is a repository of this workspace.
    pub full_name: Option<String>,
    pub scan_id: Option<String>,
}

/// The newest events, and whether older ones were left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Activity {
    pub events: Vec<Event>,
    pub truncated: bool,
}

fn event_of(row: &PgRow) -> Result<Event, sqlx::Error> {
    Ok(Event {
        at: row.try_get("at_text")?,
        stage: row.try_get("stage")?,
        decision: row.try_get("decision")?,
        reason: row.try_get("reason")?,
        actor: row.try_get("actor")?,
        asset_id: row.try_get("asset_id")?,
        full_name: row.try_get("full_name")?,
        scan_id: row.try_get("scan_id")?,
    })
}

impl AssetStore {
    /// The workspace's newest events, for its active owner.
    ///
    /// # Errors
    ///
    /// The database's, when it cannot be read.
    pub async fn activity(&self, principal: &str, workspace: &str) -> Outcome<Activity> {
        let (w, p) = (workspace.to_owned(), principal.to_owned());
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "SELECT to_char(a.at AT TIME ZONE 'UTC', {TIME}) AS at_text, a.stage, a.decision, a.reason,
                                CASE WHEN a.actor_principal_id IS NULL THEN '{service}'
                                     WHEN a.actor_principal_id = $2::uuid THEN '{you}'
                                     ELSE '{member}' END AS actor,
                                a.asset_id::text AS asset_id, r.full_name, a.job_id::text AS scan_id
                           FROM nv_asset_audit a
                           LEFT JOIN nv_asset_repositories r ON r.asset_id = a.asset_id AND r.workspace_id = $1::uuid
                          WHERE a.workspace_id = $1::uuid
                          ORDER BY a.at DESC, a.audit_id DESC
                          LIMIT {limit}",
                        service = actor::SERVICE,
                        you = actor::YOU,
                        member = actor::MEMBER,
                        limit = MAX_EVENTS + 1
                    )))
                    .bind(&w)
                    .bind(&p)
                    .fetch_all(&mut *c)
                    .await?;
                    let truncated = i64::try_from(rows.len()).unwrap_or(i64::MAX) > MAX_EVENTS;
                    let events = rows
                        .iter()
                        .take(usize::try_from(MAX_EVENTS).unwrap_or(usize::MAX))
                        .map(event_of)
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(Ok(Activity { events, truncated }))
                })
            },
        )
        .await
    }
}
