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
    /// The repository's or site's name while this workspace keeps the asset.
    pub full_name: Option<String>,
    pub scan_id: Option<String>,
    /// The audit row's own id: the same event from one read to the next.
    pub event_id: String,
    /// For a scan's own steps (043): the stage the scan had reached.
    pub scan_stage: Option<String>,
    /// For a triage decision (045): the finding it concerns. None for a
    /// decision recorded before the audit kept it.
    pub finding_id: Option<String>,
}

/// A page of events, newest first, and whether older ones were left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Activity {
    pub events: Vec<Event>,
    pub truncated: bool,
    /// Where the next, older page starts, while one remains: give it back as `before`.
    pub next_cursor: Option<String>,
}

/// Where a page starts: before this event, by its instant (microseconds
/// since the epoch) and its id, which keeps the order of one instant's
/// events. Written `<micros>_<event id>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub micros: i64,
    pub event_id: String,
}

impl Cursor {
    /// A cursor this store wrote, or `None`: digits, `_`, a lowercase UUID.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (micros, id) = text.split_once('_')?;
        let digits = (1..=19).contains(&micros.len()) && micros.bytes().all(|b| b.is_ascii_digit());
        let shaped = id.len() == 36
            && id.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }
            });
        if !digits || !shaped {
            return None;
        }
        Some(Self {
            micros: micros.parse().ok()?,
            event_id: id.to_owned(),
        })
    }
}

impl std::fmt::Display for Cursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}_{}", self.micros, self.event_id)
    }
}

/// What a page asks for: older than `before`, at most `limit` (1 to
/// [`MAX_EVENTS`]), and only events of a stage, a decision, an asset or a
/// scan. The control plane has checked each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    pub before: Option<Cursor>,
    pub limit: Option<i64>,
    pub stage: Option<String>,
    pub decision: Option<String>,
    pub asset_id: Option<String>,
    pub scan_id: Option<String>,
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
        event_id: row.try_get("event_id")?,
        scan_stage: row.try_get("scan_stage")?,
        finding_id: row.try_get("finding_id")?,
    })
}

impl AssetStore {
    /// The workspace's newest events, for its active owner.
    ///
    /// # Errors
    ///
    /// The database's, when it cannot be read.
    pub async fn activity(&self, principal: &str, workspace: &str) -> Outcome<Activity> {
        self.activity_page(principal, workspace, Page::default())
            .await
    }

    /// One page of the workspace's events, newest first, for its active
    /// owner: keyset paged by (instant, id), so a page read later starts
    /// where the one before ended whatever was added since.
    ///
    /// # Errors
    ///
    /// The database's, when it cannot be read.
    pub async fn activity_page(
        &self,
        principal: &str,
        workspace: &str,
        page: Page,
    ) -> Outcome<Activity> {
        let (w, p) = (workspace.to_owned(), principal.to_owned());
        let limit = page.limit.unwrap_or(MAX_EVENTS).clamp(1, MAX_EVENTS);
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let (micros, before) = page
                        .before
                        .map(|cursor| (cursor.micros, cursor.event_id))
                        .unzip();
                    let mut rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "SELECT to_char(a.at AT TIME ZONE 'UTC', {TIME}) AS at_text, a.stage, a.decision, a.reason,
                                CASE WHEN a.actor_principal_id IS NULL THEN '{service}'
                                     WHEN a.actor_principal_id = $2::uuid THEN '{you}'
                                     ELSE '{member}' END AS actor,
                                a.asset_id::text AS asset_id, COALESCE(r.full_name, s.target) AS full_name, a.job_id::text AS scan_id,
                                a.audit_id::text AS event_id, a.scan_stage, a.finding_id,
                                (extract(epoch FROM a.at) * 1000000)::int8 AS at_micros
                           FROM nv_asset_audit a
                           LEFT JOIN nv_asset_repositories r ON r.asset_id = a.asset_id AND r.workspace_id = $1::uuid
                           LEFT JOIN nv_asset_sites s ON s.asset_id = a.asset_id AND s.workspace_id = $1::uuid
                          WHERE a.workspace_id = $1::uuid
                            AND ($3::int8 IS NULL
                                 OR (a.at, a.audit_id) < (timestamptz 'epoch' + $3::int8 * interval '1 microsecond', $4::uuid))
                            AND ($5::text IS NULL OR a.stage = $5)
                            AND ($6::text IS NULL OR a.decision = $6)
                            AND ($7::uuid IS NULL OR a.asset_id = $7::uuid)
                            AND ($8::uuid IS NULL OR a.job_id = $8::uuid)
                          ORDER BY a.at DESC, a.audit_id DESC
                          LIMIT $9",
                        service = actor::SERVICE,
                        you = actor::YOU,
                        member = actor::MEMBER,
                    )))
                    .bind(&w)
                    .bind(&p)
                    .bind(micros)
                    .bind(before)
                    .bind(page.stage)
                    .bind(page.decision)
                    .bind(page.asset_id)
                    .bind(page.scan_id)
                    .bind(limit.saturating_add(1))
                    .fetch_all(&mut *c)
                    .await?;
                    let kept = usize::try_from(limit).unwrap_or(usize::MAX);
                    let truncated = rows.len() > kept;
                    rows.truncate(kept);
                    let next_cursor = match rows.last() {
                        Some(last) if truncated => Some(
                            Cursor {
                                micros: last.try_get("at_micros")?,
                                event_id: last.try_get("event_id")?,
                            }
                            .to_string(),
                        ),
                        _ => None,
                    };
                    let events = rows.iter().map(event_of).collect::<Result<Vec<_>, _>>()?;
                    Ok(Ok(Activity {
                        events,
                        truncated,
                        next_cursor,
                    }))
                })
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::Cursor;

    #[test]
    fn a_cursor_reads_back_what_it_wrote_and_nothing_else() {
        let cursor = Cursor {
            micros: 1_766_256_000_123_456,
            event_id: "0a1b2c3d-0000-4000-8000-000000000001".to_owned(),
        };
        assert_eq!(Cursor::parse(&cursor.to_string()), Some(cursor));
        for text in [
            "",
            "_0a1b2c3d-0000-4000-8000-000000000001",
            "12_0A1B2C3D-0000-4000-8000-000000000001",
            "12-0a1b2c3d-0000-4000-8000-000000000001",
            "12_0a1b2c3d00004000800000000000000001",
            "x1_0a1b2c3d-0000-4000-8000-000000000001",
            "99999999999999999999_0a1b2c3d-0000-4000-8000-000000000001",
            "12_0a1b2c3d-0000-4000-8000-000000000001_",
        ] {
            assert_eq!(Cursor::parse(text), None, "{text} is not a cursor");
        }
    }
}
